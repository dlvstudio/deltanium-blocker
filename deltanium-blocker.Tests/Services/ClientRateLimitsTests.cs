using System.Net;
using Deltanium.Blocker.Services;
using FluentAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Xunit;

namespace deltanium_blocker.Tests.Services;

/// <summary>Per-client limits: each address has its own allowance, this host's services have none, and a DLTP proxy
/// on this host makes its callers count as themselves.</summary>
public class ClientRateLimitsTests
{
    private static readonly IPAddress ThisHost = IPAddress.Parse("203.0.113.10");

    private static async Task<HttpClient> Server(params ClientRateLimits.Rule[] rules)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddClientRateLimits(rules, ip => IPAddress.IsLoopback(ip) || ip.Equals(ThisHost));
        var app = builder.Build();
        app.Use((ctx, next) => { ctx.Connection.RemoteIpAddress = IPAddress.Parse(ctx.Request.Headers["X-Test-Ip"].ToString()); return next(); });
        app.UseRateLimiter();
        app.MapGet("/api/chain/tip", () => "tip");
        app.MapPost("/api/chain/blocks", () => "ok");
        await app.StartAsync();
        return app.GetTestClient();
    }

    private static async Task<HttpStatusCode> Call(HttpClient c, HttpMethod m, string path, string ip, string? dltpClient = null)
    {
        var req = new HttpRequestMessage(m, path);
        req.Headers.Add("X-Test-Ip", ip);
        if (dltpClient != null) req.Headers.Add(ClientRateLimits.ClientHeader, dltpClient);
        return (await c.SendAsync(req)).StatusCode;
    }

    [Fact]
    public async Task Each_client_has_its_own_allowance_per_rule()
    {
        var c = await Server(new ClientRateLimits.Rule("blocks", 2, r => ClientRateLimits.IsWrite(r)), new("reads", 3, _ => true));
        for (var i = 0; i < 2; i++) (await Call(c, HttpMethod.Post, "/api/chain/blocks", "198.51.100.1")).Should().Be(HttpStatusCode.OK);
        var res = await c.SendAsync(new HttpRequestMessage(HttpMethod.Post, "/api/chain/blocks") { Headers = { { "X-Test-Ip", "198.51.100.1" } } });
        res.StatusCode.Should().Be(HttpStatusCode.TooManyRequests);
        res.Headers.RetryAfter!.ToString().Should().Be("60");
        (await Call(c, HttpMethod.Get, "/api/chain/tip", "198.51.100.1")).Should().Be(HttpStatusCode.OK);      // reads: own allowance
        (await Call(c, HttpMethod.Post, "/api/chain/blocks", "198.51.100.2")).Should().Be(HttpStatusCode.OK);  // another client
    }

    [Fact]
    public async Task This_hosts_services_are_not_limited_but_callers_through_its_DLTP_proxy_are()
    {
        var c = await Server(new ClientRateLimits.Rule("all", 1, _ => true));
        for (var i = 0; i < 5; i++) (await Call(c, HttpMethod.Get, "/api/chain/tip", ThisHost.ToString())).Should().Be(HttpStatusCode.OK);
        (await Call(c, HttpMethod.Get, "/api/chain/tip", "127.0.0.1")).Should().Be(HttpStatusCode.OK);

        (await Call(c, HttpMethod.Get, "/api/chain/tip", ThisHost.ToString(), "198.51.100.7")).Should().Be(HttpStatusCode.OK);
        (await Call(c, HttpMethod.Get, "/api/chain/tip", ThisHost.ToString(), "198.51.100.7")).Should().Be(HttpStatusCode.TooManyRequests);
        (await Call(c, HttpMethod.Get, "/api/chain/tip", "198.51.100.7")).Should().Be(HttpStatusCode.TooManyRequests); // same client, direct

        // A remote caller cannot pick who it counts as.
        (await Call(c, HttpMethod.Get, "/api/chain/tip", "198.51.100.8", "198.51.100.9")).Should().Be(HttpStatusCode.OK);
        (await Call(c, HttpMethod.Get, "/api/chain/tip", "198.51.100.8", "198.51.100.10")).Should().Be(HttpStatusCode.TooManyRequests);
    }

    [Fact]
    public void Numbers_can_be_changed_and_the_limits_turned_off_by_environment()
    {
        var env = new Dictionary<string, string?> { ["RATE_LIMIT_BLOCKS"] = "500", ["RATE_LIMIT"] = "off" };
        ClientRateLimits.WithOverrides(BlockerRateLimits.Rules, k => env.GetValueOrDefault(k)).First(r => r.Name == "blocks").PerMinute.Should().Be(500);
        ClientRateLimits.Enabled(k => env.GetValueOrDefault(k)).Should().BeFalse();
        ClientRateLimits.Enabled(_ => null).Should().BeTrue();
    }

    [Fact]
    public void Blocks_pushed_by_peers_have_their_own_rule()
    {
        var ctx = new DefaultHttpContext();
        ctx.Request.Method = "POST"; ctx.Request.Path = "/api/chain/blocks";
        BlockerRateLimits.Rules.First(r => r.Applies(ctx.Request)).Name.Should().Be("blocks");
        ctx.Request.Method = "GET";
        BlockerRateLimits.Rules.First(r => r.Applies(ctx.Request)).Name.Should().Be("reads");
    }
}
