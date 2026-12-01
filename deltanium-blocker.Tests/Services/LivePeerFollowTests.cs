using Deltanium.Blocker.Core;
using Deltanium.Blocker.Services;
using Deltanium.Blocker.Services.Peers;
using Deltanium.Blocker.Services.Utils;
using deltanium_blocker.Tests.Helpers;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using NBitcoin;
using Xunit;
using Xunit.Abstractions;

namespace deltanium_blocker.Tests.Services;

/// <summary>
/// Follows a real Blocker from an empty chain and checks every block it serves, like a new Blocker joining.
/// Runs only with LIVE_PEER=https://… (plus NETWORK_ID and LIVE_CENTRAL=https://… for that network); otherwise skipped.
/// </summary>
public class LivePeerFollowTests(ITestOutputHelper output)
{
    [Fact]
    public async Task A_new_Blocker_follows_a_live_peer_and_checks_every_block()
    {
        var peer = Environment.GetEnvironmentVariable("LIVE_PEER");
        var centralUrl = Environment.GetEnvironmentVariable("LIVE_CENTRAL");
        if (string.IsNullOrWhiteSpace(peer) || string.IsNullOrWhiteSpace(centralUrl)) return;

        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
        var key = System.Text.Json.JsonDocument.Parse(await http.GetStringAsync($"{centralUrl}/api/blockcreatornode/decision-key"))
            .RootElement.GetProperty("publicKey").GetString()!;
        var me = new Key();
        var config = TestDataBuilder.CreateNodeConfig(me.PubKey.ToHex(), me.ToHex()).With(centralApiPublicKey: key, centralEndpoint: new Uri(centralUrl));
        var state = new NodeState(TestDataBuilder.CreateTempBlockStore());
        var pool = new TransactionPool(TestDataBuilder.CreateTempMempoolPath(), TestDataBuilder.CreateLogger<TransactionPool>());
        var ledger = new Deltanium.Blocker.Services.Ledger.ChainLedgerService(state);
        var rules = new TransactionValidationService(NullLogger<TransactionValidationService>.Instance, key);
        rules.LedgerAuthUsedBefore = (sig, seq) => ledger.Snapshot().AuthUsedBefore(sig, seq);
        var superAdmin = System.Text.Json.JsonDocument.Parse(await http.GetStringAsync($"{centralUrl}/api/explorer/keys"))
            .RootElement.GetProperty("superAdmin").GetProperty("publicKey").GetString();
        rules.LedgerContextFor = (seq, earlier) => Deltanium.Blocker.Services.Ledger.LedgerContexts.From(
            ledger.Snapshot(), state.Chain, pool.Snapshot(), earlier, seq, superAdmin);
        var peers = new PeerDirectory(config, http, extraEndpoints: Array.Empty<string>());
        await peers.RefreshAsync(force: true);
        var acceptor = new PeerBlockAcceptor(config, state, pool, new BlockValidator(config, NullLogger<BlockValidator>.Instance, ledger), rules, peers);
        var sync = new PeerSyncService(peers, acceptor, state, http);
        output.WriteLine($"peer {peer}");

        // A tcps:// peer (LIVE_PEER_KEY = its registered key) is followed over DLTP, the way a TCP-only Blocker is.
        var baseUrl = peer.StartsWith("tcps://")
            ? Deltanium.Blocker.Dltp.DltpAddress.Of(null, peer, Environment.GetEnvironmentVariable("LIVE_PEER_KEY"))
            : peer.TrimEnd('/');
        if (peer.StartsWith("tcps://")) sync = new PeerSyncService(peers, acceptor, state);   // DLTP-routing client
        var added = await sync.CatchUpFromAsync(baseUrl);
        var tipClient = new HttpClient(new Deltanium.Blocker.Dltp.DltpRoutingHandler());
        var tip = System.Text.Json.JsonDocument.Parse(await tipClient.GetStringAsync($"{baseUrl}/api/chain/tip")).RootElement;
        output.WriteLine($"followed {added} blocks; strict since {acceptor.StrictSince:o}; " +
                         $"local tip {state.Height} {state.LatestBlockId}; peer tip {tip.GetProperty("height")} {tip.GetProperty("id")}; " +
                         $"blocks with a Central slot: {state.Chain.Count(b => b.SlotNonce.Length > 0)}; " +
                         $"ledger windows applied: {ledger.Snapshot().AppliedSeq}; system rules since {rules.LedgerSystemSince:o}");
        state.Height.Should().BeGreaterThanOrEqualTo(tip.GetProperty("height").GetInt64() - 1);
    }
}
