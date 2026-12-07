using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using Deltanium.Blocker.Services;

namespace Deltanium.Blocker.Dltp;

/// <summary>Where to dial a TCP-only node, and the node key that must answer when the address is an IP.</summary>
public record DltpTarget(bool Tls, string Host, int Port, string? NodePublicKey)
{
    /// <summary>IP-address endpoints authenticate with the node key instead of a CA certificate.</summary>
    public bool KeyMode => Tls && DltpAddress.IsIpLiteral(Host, out _);
}

/// <summary>
/// Same rules as Central's NodeAddress: a peer is reached over HTTPS when it has an HTTPS endpoint, otherwise over
/// DLTP at its tcps:// endpoint through a stand-in https://host:port URL that <see cref="DltpRoutingHandler"/> sends
/// over TCP. An IP endpoint must be public (no loopback or private ranges) and the node proves its registered key.
/// </summary>
public static class DltpAddress
{
    private static readonly Regex TcpRe = new(@"^(tcps?)://([A-Za-z0-9.\-]+|\[[0-9a-fA-F:.]+\]):(\d{1,5})/?$", RegexOptions.Compiled);
    private static readonly ConcurrentDictionary<string, DltpTarget> TcpOnly = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Local addresses only in tests and development, so a peer list cannot point a Blocker at its own network.</summary>
    public static bool AllowLocal { get; set; } =
        string.Equals(Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT"), "Development", StringComparison.OrdinalIgnoreCase);

    /// <summary>Base URL to reach a peer ("" when it has no usable endpoint).</summary>
    public static string Of(string? httpsEndpoint, string? tcpEndpoint, string? nodePublicKey)
    {
        var https = (httpsEndpoint ?? "").Trim().TrimEnd('/');
        if (https.StartsWith("http", StringComparison.OrdinalIgnoreCase)) return https;
        if (!IsAcceptableTcp(tcpEndpoint) || !TryParseTcp(tcpEndpoint, out var tls, out var host, out var port)) return "";
        var authority = $"{host}:{port}";
        TcpOnly[authority] = new DltpTarget(tls, host, port, string.IsNullOrWhiteSpace(nodePublicKey) ? null : nodePublicKey.Trim());
        return "https://" + authority;
    }

    public static bool TryParseTcp(string? value, out bool tls, out string host, out int port)
    {
        tls = false; host = ""; port = 0;
        var m = TcpRe.Match((value ?? "").Trim());
        if (!m.Success || !int.TryParse(m.Groups[3].Value, out port) || port is < 1 or > 65535) return false;
        tls = m.Groups[1].Value == "tcps";
        host = m.Groups[2].Value.ToLowerInvariant();
        return true;
    }

    public static bool IsAcceptableTcp(string? value)
    {
        if (!TryParseTcp(value, out var tls, out var host, out _)) return false;
        if (host is "auto") return false;
        if (AllowLocal && (host is "localhost" || (IsIpLiteral(host, out var l) && IPAddress.IsLoopback(l)))) return true;
        if (!tls) return false;
        if (host == "localhost") return false;
        if (IsIpLiteral(host, out var ip)) return IsPublicIp(ip);
        return host.Contains('.');
    }

    public static bool IsIpLiteral(string host, out IPAddress ip) => IPAddress.TryParse(host.Trim('[', ']'), out ip!);

    public static bool IsPublicIp(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) return false;
        var b = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork)
            return !(b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] >= 224 ||
                     (b[0] == 100 && b[1] >= 64 && b[1] <= 127) || (b[0] == 169 && b[1] == 254) ||
                     (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) ||
                     (b[0] == 192 && b[1] == 0 && b[2] == 0) || (b[0] == 198 && (b[1] == 18 || b[1] == 19)));
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            return !(ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || (b[0] & 0xFE) == 0xFC);
        return false;
    }

    internal static bool TryGetTcp(Uri uri, out DltpTarget target) =>
        TcpOnly.TryGetValue($"{uri.Host}:{uri.Port}", out target!) || TcpOnly.TryGetValue($"[{uri.Host}]:{uri.Port}", out target!);
}

/// <summary>
/// HttpClient handler: requests for TCP-only peers go over DLTP (one connection per request), everything else over
/// HTTPS as before. Port of Central's DltpRoutingHandler, using this node's wire format and identity check.
/// </summary>
public class DltpRoutingHandler : DelegatingHandler
{
    private static long _nextId;

    public DltpRoutingHandler() : base(new HttpClientHandler()) { }
    public DltpRoutingHandler(HttpMessageHandler inner) : base(inner) { }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        if (request.RequestUri == null || !DltpAddress.TryGetTcp(request.RequestUri, out var target))
            return await base.SendAsync(request, ct);
        return await SendDltpAsync(target, request, ct);
    }

    public static async Task<HttpResponseMessage> SendDltpAsync(DltpTarget target, HttpRequestMessage request, CancellationToken ct)
    {
        var (tls, host, port) = (target.Tls, target.Host, target.Port);
        if (target.KeyMode && string.IsNullOrWhiteSpace(target.NodePublicKey))
            throw new HttpRequestException($"DLTP {host}:{port}: an IP endpoint needs the node's public key to authenticate it");
        var dreq = new DltpRequest
        {
            Id = Interlocked.Increment(ref _nextId),
            Method = request.Method.Method,
            Path = request.RequestUri!.PathAndQuery,
        };
        dreq.Headers["Host"] = request.RequestUri.Authority;
        foreach (var h in request.Headers) dreq.Headers[h.Key] = string.Join(",", h.Value);
        if (request.Content != null)
        {
            foreach (var h in request.Content.Headers) dreq.Headers[h.Key] = string.Join(",", h.Value);
            var bytes = await request.Content.ReadAsByteArrayAsync(ct);
            if (bytes.Length > 0) dreq.Body = Convert.ToBase64String(bytes);
        }

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(host.Trim('[', ']'), port, ct);
        await using var raw = tcp.GetStream();
        Stream stream = raw;
        SslStream? ssl = null;
        try
        {
            if (tls)
            {
                var options = new SslClientAuthenticationOptions { TargetHost = host.Trim('[', ']') };
                // IP endpoint: the certificate is self-signed; the node key vouches for it below (HELLO).
                if (target.KeyMode) options.RemoteCertificateValidationCallback = (_, cert, _, _) => cert != null;
                ssl = new SslStream(raw, leaveInnerStreamOpen: true);
                await ssl.AuthenticateAsClientAsync(options, ct);
                stream = ssl;
            }
            await Wire.WritePrefaceAsync(stream, ct);
            await Wire.ExpectPrefaceAsync(stream, ct);
            if (target.KeyMode) await ProveNodeAsync(stream, ssl!, target, ct);
            await Wire.WriteFrameAsync(stream, dreq, ct);
            var dres = await Wire.ReadFrameOrEndAsync<DltpResponse>(stream, ct)
                       ?? throw new HttpRequestException("DLTP connection closed before the response");
            if (dres.Id != dreq.Id) throw new HttpRequestException("DLTP response id mismatch");
            var response = new HttpResponseMessage((HttpStatusCode)dres.Status) { RequestMessage = request };
            var body = string.IsNullOrEmpty(dres.Body) ? Array.Empty<byte>() : Convert.FromBase64String(dres.Body);
            response.Content = new ByteArrayContent(body);
            foreach (var (k, v) in dres.Headers)
                if (!response.Headers.TryAddWithoutValidation(k, v))
                    response.Content.Headers.TryAddWithoutValidation(k, v);
            return response;
        }
        finally
        {
            if (ssl != null) await ssl.DisposeAsync();
        }
    }

    /// <summary>The ML-DSA key a node bound on chain (set at startup from the social index); null skips that half.</summary>
    public static Func<string, Deltanium.Blocker.Services.DsaBinding?>? BindingFor { get; set; }

    /// <summary>HELLO: the node must sign this connection's TLS certificate with its registered key (and, once it bound
    /// an ML-DSA key and from PQ_SYSTEM_REQUIRED_SINCE, with that too: X-Node-PQ-Proof).</summary>
    private static async Task ProveNodeAsync(Stream stream, SslStream ssl, DltpTarget target, CancellationToken ct)
    {
        var cert = ssl.RemoteCertificate ?? throw new HttpRequestException("DLTP: no server certificate");
        var certHash = Convert.ToHexString(SHA256.HashData(cert.GetRawCertData())).ToLowerInvariant();
        await Wire.WriteFrameAsync(stream, new DltpRequest { Id = 0, Method = "HELLO", Path = "/" }, ct);
        var hello = await Wire.ReadFrameOrEndAsync<DltpResponse>(stream, ct)
                    ?? throw new HttpRequestException("DLTP: no HELLO answer");
        var h = new Dictionary<string, string>(hello.Headers, StringComparer.OrdinalIgnoreCase);
        h.TryGetValue("X-Node-PubKey", out var pk);
        h.TryGetValue("X-Node-Proof", out var proof);
        if (hello.Id != 0 || hello.Status != 200 || string.IsNullOrEmpty(pk) || string.IsNullOrEmpty(proof) ||
            !string.Equals(pk.Trim(), target.NodePublicKey!.Trim(), StringComparison.OrdinalIgnoreCase) ||
            !SignatureVerifier.Verify(target.NodePublicKey!, "DLTP-ID|" + certHash, proof))
            throw new HttpRequestException($"DLTP {target.Host}:{target.Port}: the node did not prove its registered key");
        h.TryGetValue(Deltanium.Blocker.Services.NodePq.ProofHeader, out var pqProof);
        if (Deltanium.Blocker.Services.NodePq.ProofError(BindingFor?.Invoke(target.NodePublicKey!), "DLTP-ID|" + certHash, pqProof,
                DateTimeOffset.UtcNow.ToUnixTimeSeconds()) is { } pqError)
            throw new HttpRequestException($"DLTP {target.Host}:{target.Port}: {pqError}");
    }
}
