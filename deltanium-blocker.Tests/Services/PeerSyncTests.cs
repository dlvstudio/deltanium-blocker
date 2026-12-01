using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Deltanium.Blocker.Core;
using Deltanium.Blocker.Services;
using Deltanium.Blocker.Services.Peers;
using Deltanium.Blocker.Services.Utils;
using deltanium_blocker.Tests.Helpers;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using NBitcoin;
using Block = Deltanium.Blocker.Core.Block;
using Transaction = Deltanium.Blocker.Core.Transaction;
using Xunit;

namespace deltanium_blocker.Tests.Services;

/// <summary>Two Blockers on one chain: blocks made by one are pushed to / pulled by the other, which checks them fully.</summary>
public class PeerSyncTests
{
    private static readonly DateTime Strict = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
    private readonly Key _central = new();
    private readonly Key _keyA = new();
    private readonly Key _keyB = new();
    private readonly Block _genesis = TestDataBuilder.CreateGenesisBlock();

    private string Central => _central.PubKey.ToHex();

    private static string Sign(Key key, string message) =>
        Convert.ToBase64String(key.Sign(new uint256(SHA256.HashData(Encoding.UTF8.GetBytes(message)))).ToDER());

    private sealed class Node
    {
        public required NodeConfig Config;
        public required NodeState State;
        public required TransactionPool Pool;
        public required BlockBuilder Builder;
        public required PeerDirectory Peers;
        public required PeerBlockAcceptor Acceptor;
        public required TransactionValidationService Rules;
    }

    private Node MakeNode(Key key, params Key[] activeBlockers)
    {
        var config = TestDataBuilder.CreateNodeConfig(key.PubKey.ToHex(), key.ToHex()).With(centralApiPublicKey: Central);
        var state = new NodeState(TestDataBuilder.CreateTempBlockStore());
        state.AddBlock(_genesis);
        var pool = new TransactionPool(TestDataBuilder.CreateTempMempoolPath(), TestDataBuilder.CreateLogger<TransactionPool>());
        var rules = new TransactionValidationService(NullLogger<TransactionValidationService>.Instance, Central)
        {
            LedgerAuthMode = "enforce", LedgerAuthSince = Strict
        };
        var peers = new PeerDirectory(config, extraEndpoints: Array.Empty<string>());
        peers.Set(activeBlockers.Select(k => new PeerInfo(k.PubKey.ToHex(), "http://" + k.PubKey.ToHex()[..8])));
        var acceptor = new PeerBlockAcceptor(config, state, pool, new BlockValidator(config, NullLogger<BlockValidator>.Instance),
            rules, peers) { StrictSince = Strict };
        return new Node
        {
            Config = config, State = state, Pool = pool, Peers = peers, Acceptor = acceptor, Rules = rules,
            Builder = new BlockBuilder(config, pool, state, TestDataBuilder.CreateLogger<BlockBuilder>())
        };
    }

    /// <summary>The node asks Central for a slot (Central signs it) and makes its block.</summary>
    private Block Make(Node n, Key? slotSigner = null, string? grantedTo = null)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var nonce = Guid.NewGuid().ToString("N");
        var to = grantedTo ?? n.Config.NodePublicKey;
        var sig = Sign(slotSigner ?? _central, $"BLOCK_SLOT|{to}|{now - 5}|{now + 60}|{nonce}|True");
        var block = n.Builder.BuildBlock(new CentralAuthorization(sig, Central, 0, null, null, now - 5, now + 60, nonce));
        n.State.TryAppend(block, () => true).Should().BeTrue();
        n.Pool.Remove(block.Transactions.Select(t => t.Id));
        return block;
    }

    [Fact]
    public async Task A_block_made_by_one_Blocker_is_checked_and_added_by_the_other()
    {
        var a = MakeNode(_keyA, _keyA, _keyB);
        var b = MakeNode(_keyB, _keyA, _keyB);
        var b1 = Make(a);
        (await b.Acceptor.TryAcceptAsync(b1)).Verdict.Should().Be(PeerBlockVerdict.Accepted);
        (await b.Acceptor.TryAcceptAsync(b1)).Verdict.Should().Be(PeerBlockVerdict.Known);
        b.State.LatestBlockId.Should().Be(a.State.LatestBlockId);

        // And the other way round: B makes the next block, A takes it.
        var b2 = Make(b);
        (await a.Acceptor.TryAcceptAsync(b2)).Verdict.Should().Be(PeerBlockVerdict.Accepted);
        a.State.Height.Should().Be(2);
    }

    /// <summary>A slot Central bound to (height, previous id), as Central grants them since 2026-12-01.</summary>
    private Block MakeBound(Node n, long slotHeight, string previousId)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var nonce = Guid.NewGuid().ToString("N");
        var sig = Sign(_central, $"BLOCK_SLOT|{n.Config.NodePublicKey}|{now - 5}|{now + 60}|{nonce}|True" + Block.SlotParent(slotHeight, previousId));
        var block = n.Builder.BuildBlock(new CentralAuthorization(sig, Central, 0, null, null, now - 5, now + 60, nonce, slotHeight, previousId));
        n.State.TryAppend(block, () => true).Should().BeTrue();
        return block;
    }

    [Fact]
    public async Task A_bound_slot_is_good_only_for_the_block_it_names()
    {
        var a = MakeNode(_keyA, _keyA, _keyB);
        var b = MakeNode(_keyB, _keyA, _keyB);
        var b1 = MakeBound(a, 1, _genesis.Id);
        b1.SlotBound.Should().BeTrue();
        (await b.Acceptor.TryAcceptAsync(b1)).Verdict.Should().Be(PeerBlockVerdict.Accepted);

        // A slot Central gave for height 1 cannot make height 2 (the fork of 2026-12-01 needed exactly that freedom).
        var reused = MakeBound(a, 1, _genesis.Id);
        reused.Height.Should().Be(2);
        (await b.Acceptor.TryAcceptAsync(reused)).Reason.Should().Contain("did not grant");
        // Nor can the binding be dropped on the way: the id and Central's signature both cover it.
        var c = MakeNode(_keyB, _keyA, _keyB);
        (await c.Acceptor.TryAcceptAsync(b1 with { SlotBound = false })).Verdict.Should().Be(PeerBlockVerdict.Invalid);
    }

    [Fact]
    public async Task A_slot_Central_did_not_grant_is_refused()
    {
        var a = MakeNode(_keyA, _keyA, _keyB);
        var b = MakeNode(_keyB, _keyA, _keyB);
        var forged = Make(a, slotSigner: _keyA);                         // the creator signed its own slot
        (await b.Acceptor.TryAcceptAsync(forged)).Reason.Should().Contain("did not grant");

        var a2 = MakeNode(_keyA, _keyA, _keyB);
        var other = Make(a2, grantedTo: _keyB.PubKey.ToHex());           // slot given to B, used by A
        (await b.Acceptor.TryAcceptAsync(other)).Verdict.Should().Be(PeerBlockVerdict.Invalid);
    }

    [Fact]
    public async Task A_block_from_a_node_that_is_not_an_active_Blocker_is_refused()
    {
        var a = MakeNode(_keyA, _keyA);
        var b = MakeNode(_keyB, _keyB);                                  // B's list does not have A
        (await b.Acceptor.TryAcceptAsync(Make(a))).Reason.Should().Contain("not an active Blocker");
    }

    [Fact]
    public async Task An_edited_block_is_refused()
    {
        var a = MakeNode(_keyA, _keyA, _keyB);
        var b = MakeNode(_keyB, _keyA, _keyB);
        var block = Make(a);
        (await b.Acceptor.TryAcceptAsync(block with { Timestamp = block.Timestamp + 1 })).Verdict.Should().Be(PeerBlockVerdict.Invalid);
        (await b.Acceptor.TryAcceptAsync(block with { CreatorSignature = "" })).Verdict.Should().Be(PeerBlockVerdict.Invalid);
        (await b.Acceptor.TryAcceptAsync(block)).Verdict.Should().Be(PeerBlockVerdict.Accepted);
    }

    [Fact]
    public async Task A_block_with_a_debit_the_owner_did_not_sign_is_refused()
    {
        var a = MakeNode(_keyA, _keyA, _keyB);
        var b = MakeNode(_keyB, _keyA, _keyB);
        var user = new Key().PubKey.ToHex();
        var rows = "[{\"id\":\"r1\",\"from\":\"" + user + "\",\"to\":\"" + _keyA.PubKey.ToHex() +
                   "\",\"amount\":\"5.0000000000\",\"kind\":\"fee:bandwidth\",\"refId\":\"f\",\"at\":\"2026-12-02T00:00:00.000000Z\"}]";
        const string id = "lr-000000000001-0000";
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var payload = TransactionValidationService.LedgerRowsSignPayload(id, ts, 1, 0, 1, rows);
        var data = JsonSerializer.Deserialize<Dictionary<string, object>>(JsonSerializer.Serialize(new { anchorSeq = 1, part = 0, parts = 1, rows }))!;
        a.Pool.TryAdd(new Transaction
        {
            Id = id, Type = TransactionType.LedgerRows, From = Central, To = "", Data = data, Timestamp = ts,
            Signature = Sign(_central, payload), SignPayload = payload
        }).Should().BeTrue();
        var (verdict, reason) = await b.Acceptor.TryAcceptAsync(Make(a));    // A (wrongly) put it in a block
        verdict.Should().Be(PeerBlockVerdict.Invalid);
        reason.Should().Contain("without the owner's signature");
        b.State.Height.Should().Be(0);
    }

    [Fact]
    public async Task Blocks_out_of_order_or_on_another_branch_are_not_added()
    {
        var a = MakeNode(_keyA, _keyA, _keyB);
        var b = MakeNode(_keyB, _keyA, _keyB);
        Make(a);
        var second = Make(a);
        (await b.Acceptor.TryAcceptAsync(second)).Verdict.Should().Be(PeerBlockVerdict.Gap);

        var own = Make(b);                                               // B already has its own block at height 1
        (await b.Acceptor.TryAcceptAsync(a.State.Chain[1])).Verdict.Should().Be(PeerBlockVerdict.Fork);
        b.State.LatestBlockId.Should().Be(own.Id);
    }

    [Fact]
    public async Task A_Blocker_that_was_away_catches_up_from_a_peer()
    {
        var a = MakeNode(_keyA, _keyA, _keyB);
        var b = MakeNode(_keyB, _keyA, _keyB);
        for (var i = 0; i < 7; i++) Make(a);
        var http = new HttpClient(new PeerStub(a.State)) { BaseAddress = new Uri("http://a") };
        var sync = new PeerSyncService(b.Peers, b.Acceptor, b.State, http);
        (await sync.CatchUpFromAsync("http://a")).Should().Be(7);
        b.State.LatestBlockId.Should().Be(a.State.LatestBlockId);
        (await sync.CatchUpFromAsync("http://a")).Should().Be(0);
    }

    /// <summary>Serves a node's /api/chain endpoints the way ChainController does.</summary>
    private sealed class PeerStub(NodeState state) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var path = request.RequestUri!.AbsolutePath;
            object body = path.EndsWith("/tip")
                ? new ChainTip(state.Height, state.LatestBlockId)
                : state.Chain.Where(x => x.Height >= long.Parse(System.Web.HttpUtility.ParseQueryString(request.RequestUri.Query)["from"]!))
                    .OrderBy(x => x.Height).Take(PeerSyncService.Page).ToList();
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(body, options: PeerSyncService.Json) });
        }
    }
}
