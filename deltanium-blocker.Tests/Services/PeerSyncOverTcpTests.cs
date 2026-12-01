using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Deltanium.Blocker.Core;
using Deltanium.Blocker.Dltp;
using Deltanium.Blocker.Services;
using Deltanium.Blocker.Services.Peers;
using Deltanium.Blocker.Services.Utils;
using deltanium_blocker.Tests.Helpers;
using FluentAssertions;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using NBitcoin;
using Xunit;
using Block = Deltanium.Blocker.Core.Block;

namespace deltanium_blocker.Tests.Services;

/// <summary>
/// A Blocker with only a tcps:// endpoint (a home computer, no domain): another Blocker reaches it over DLTP, checks
/// that it holds its registered key (HELLO over the TLS certificate), and catches up its chain over TCP.
/// </summary>
public class PeerSyncOverTcpTests
{
    private static int FreePort()
    {
        var l = new TcpListener(IPAddress.Loopback, 0); l.Start();
        var p = ((IPEndPoint)l.LocalEndpoint).Port; l.Stop(); return p;
    }

    /// <summary>Stands in for node A's HTTP pipeline: the /api/chain endpoints, as ChainController serves them.</summary>
    private static HttpListener ServeChain(NodeState state, int port)
    {
        var http = new HttpListener();
        http.Prefixes.Add($"http://127.0.0.1:{port}/");
        http.Start();
        _ = Task.Run(async () =>
        {
            while (http.IsListening)
            {
                HttpListenerContext ctx;
                try { ctx = await http.GetContextAsync(); } catch { return; }
                object body = ctx.Request.Url!.AbsolutePath.EndsWith("/tip")
                    ? new ChainTip(state.Height, state.LatestBlockId)
                    : state.Chain.Where(b => b.Height >= long.Parse(ctx.Request.QueryString["from"] ?? "0")).OrderBy(b => b.Height).Take(50).ToList();
                var bytes = JsonSerializer.SerializeToUtf8Bytes(body, PeerSyncService.Json);
                ctx.Response.ContentType = "application/json";
                await ctx.Response.OutputStream.WriteAsync(bytes);
                ctx.Response.Close();
            }
        });
        return http;
    }

    [Fact]
    public async Task A_Blocker_reachable_only_over_TCP_is_followed_after_it_proves_its_key()
    {
        DltpAddress.AllowLocal = true;
        var central = new Key();
        var keyA = new Key();
        var keyB = new Key();
        var genesis = TestDataBuilder.CreateGenesisBlock();

        // Node A: a chain of 5 blocks, served only over DLTP.
        var configA = TestDataBuilder.CreateNodeConfig(keyA.PubKey.ToHex(), keyA.ToHex()).With(centralApiPublicKey: central.PubKey.ToHex());
        var stateA = new NodeState(TestDataBuilder.CreateTempBlockStore());
        stateA.AddBlock(genesis);
        var builderA = new BlockBuilder(configA, new TransactionPool(TestDataBuilder.CreateTempMempoolPath(), TestDataBuilder.CreateLogger<TransactionPool>()),
            stateA, TestDataBuilder.CreateLogger<BlockBuilder>());
        for (var i = 0; i < 5; i++)
        {
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var nonce = Guid.NewGuid().ToString("N");
            var sig = Convert.ToBase64String(central.Sign(new uint256(System.Security.Cryptography.SHA256.HashData(
                Encoding.UTF8.GetBytes($"BLOCK_SLOT|{keyA.PubKey.ToHex()}|{now - 5}|{now + 60}|{nonce}|True")))).ToDER());
            var b = builderA.BuildBlock(new CentralAuthorization(sig, central.PubKey.ToHex(), 0, null, null, now - 5, now + 60, nonce));
            stateA.TryAppend(b, () => true);
        }
        var httpPort = FreePort();
        var dltpPort = FreePort();
        using var upstream = ServeChain(stateA, httpPort);
        var cfg = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Dltp:Port"] = dltpPort.ToString(), ["Dltp:Upstream"] = $"http://127.0.0.1:{httpPort}"
        }).Build();
        var listener = new NodeDltpService(cfg, new Mock<IServer>().Object,
            new NodeDltpOptions { NodeKey = () => keyA, CentralUrl = () => null, Role = "blockcreatornode" },
            NullLogger<NodeDltpService>.Instance);
        using var stop = new CancellationTokenSource();
        await listener.StartAsync(stop.Token);
        await Task.Delay(500);

        // Node B: knows A only by key and tcps:// endpoint.
        var configB = TestDataBuilder.CreateNodeConfig(keyB.PubKey.ToHex(), keyB.ToHex()).With(centralApiPublicKey: central.PubKey.ToHex());
        var stateB = new NodeState(TestDataBuilder.CreateTempBlockStore());
        stateB.AddBlock(genesis);
        var poolB = new TransactionPool(TestDataBuilder.CreateTempMempoolPath(), TestDataBuilder.CreateLogger<TransactionPool>());
        var peersB = new PeerDirectory(configB, extraEndpoints: Array.Empty<string>());
        var endpointA = DltpAddress.Of(null, $"tcps://127.0.0.1:{dltpPort}", keyA.PubKey.ToHex());
        endpointA.Should().StartWith("https://127.0.0.1:");
        peersB.Set(new[] { new PeerInfo(keyA.PubKey.ToHex(), endpointA) });
        var acceptorB = new PeerBlockAcceptor(configB, stateB, poolB, new BlockValidator(configB, NullLogger<BlockValidator>.Instance),
            new TransactionValidationService(NullLogger<TransactionValidationService>.Instance, central.PubKey.ToHex()), peersB)
        { StrictSince = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc) };
        var syncB = new PeerSyncService(peersB, acceptorB, stateB);   // default client: DLTP for tcps:// peers

        (await syncB.CatchUpFromAsync(endpointA)).Should().Be(5);
        stateB.LatestBlockId.Should().Be(stateA.LatestBlockId);

        // A node at that address that does not hold the registered key is refused.
        var impostor = DltpAddress.Of(null, $"tcps://127.0.0.1:{dltpPort}", new Key().PubKey.ToHex());
        var act = () => new HttpClient(new DltpRoutingHandler()).GetStringAsync($"{impostor}/api/chain/tip");
        (await act.Should().ThrowAsync<HttpRequestException>()).Which.Message.Should().Contain("did not prove");

        stop.Cancel();
        await listener.StopAsync(CancellationToken.None);
    }

    [Theory]
    [InlineData("tcps://203.0.113.7:7333", true)]
    [InlineData("tcps://node.example.com:7333", true)]
    [InlineData("tcps://10.0.0.5:7333", false)]      // private network
    [InlineData("tcps://192.168.1.10:7333", false)]
    [InlineData("tcp://203.0.113.7:7333", false)]    // TLS required
    [InlineData("tcps://auto:7333", false)]
    public void Only_public_TLS_endpoints_are_dialled(string endpoint, bool ok)
    {
        DltpAddress.AllowLocal = false;
        DltpAddress.IsAcceptableTcp(endpoint).Should().Be(ok);
        DltpAddress.AllowLocal = true;
    }
}
