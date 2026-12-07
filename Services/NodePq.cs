using System;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Deltanium.Blocker.Core;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using NBitcoin;

namespace Deltanium.Blocker.Services
{
    /// <summary>
    /// A node's own ML-DSA key (Blockers and Stores): <see cref="SystemPq.PublicKey"/> of its secp256k1 key, bound on chain
    /// like a user's (profile dsa, a free first binding with proof of work). Once bound, the network's user rules apply
    /// to the node too: its requests to Central carry X-PQ-Signature (request context), and from PQ_SYSTEM_REQUIRED_SINCE
    /// its DLTP identity proof (X-Node-PQ-Proof) and its version attestations need their ML-DSA half (system context).
    /// </summary>
    public static class NodePq
    {
        public const string ProofHeader = "X-Node-PQ-Proof";

        public static string PrivateHex(Key key) => Convert.ToHexString(key.ToBytes()).ToLowerInvariant();

        public static string Dsa(Key key) => SystemPq.PublicKey(PrivateHex(key));

        /// <summary>X-PQ-Signature for a request this node signs (the same unscoped text as its X-Signature).</summary>
        public static void AddRequestSignature(HttpRequestMessage request, Key key, string unscopedMessage) =>
            request.Headers.TryAddWithoutValidation("X-PQ-Signature", SystemPq.SignRequest(PrivateHex(key), unscopedMessage));

        /// <summary>Null when a node's ML-DSA proof over [message] (system context) is fine or not needed: the node has
        /// not bound an ML-DSA key, or it is before PQ_SYSTEM_REQUIRED_SINCE. Else why not.</summary>
        public static string? ProofError(DsaBinding? binding, string message, string? pqProof, long unixSeconds)
        {
            if (binding == null || !SystemPq.Required(unixSeconds)) return null;
            return SystemPq.Verify(binding.Dsa, message, pqProof) ? null : "the node's ML-DSA proof is missing or not valid";
        }

        /// <summary>Central's free-binding proof of work (PqBindings.CheckWork): 16 leading zero bits of
        /// SHA-256(scope("deltanium/pq-bind v1\n" + compressed key + "\n" + sha256hex(dsa)) + "\n" + nonce).</summary>
        public static string BindWork(string publicKey, string dsa, int bits = 16)
        {
            var pk = new PubKey(publicKey).Compress().ToHex();
            var prefix = Encoding.UTF8.GetBytes(NetworkScope.Scope("deltanium/pq-bind v1\n" + pk + "\n" +
                Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(dsa.Trim()))).ToLowerInvariant()) + "\n");
            for (long n = 0; ; n++)
            {
                var h = SHA256.HashData([.. prefix, .. Encoding.UTF8.GetBytes(n.ToString())]);
                var ok = true;
                for (var i = 0; i < bits && ok; i++) ok = (h[i / 8] & (0x80 >> (i % 8))) == 0;
                if (ok) return n.ToString();
            }
        }

        /// <summary>Sends the node's binding ProfileUpdate to Central (ECDSA, ML-DSA by the key it binds, proof of work).</summary>
        public static async Task<(bool Ok, string Detail)> BindAsync(HttpClient http, string centralBase, Key key, CancellationToken ct = default)
        {
            var pk = key.PubKey.Compress().ToHex();
            var dsa = Dsa(key);
            var body = JsonSerializer.Serialize(new
            {
                id = Guid.NewGuid().ToString("N"), type = "ProfileUpdate", from = pk, fee = 0,
                data = new { profile = new { dsa } }
            });
            const string path = "/api/tx/submit";
            var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
            var message = "POST" + path + ts + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(body))).ToLowerInvariant();
            using var req = new HttpRequestMessage(HttpMethod.Post, centralBase.TrimEnd('/') + path)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            };
            req.Headers.TryAddWithoutValidation("X-User-PubKey", pk);
            req.Headers.TryAddWithoutValidation("X-Timestamp", ts);
            req.Headers.TryAddWithoutValidation("X-Signature",
                Convert.ToBase64String(key.Sign(new uint256(SHA256.HashData(Encoding.UTF8.GetBytes(NetworkScope.Scope(message))))).ToDER()));
            AddRequestSignature(req, key, message);
            req.Headers.TryAddWithoutValidation("X-PQ-Bind-Work", BindWork(pk, dsa));
            using var res = await http.SendAsync(req, ct);
            return (res.IsSuccessStatusCode, $"{(int)res.StatusCode} {await res.Content.ReadAsStringAsync(ct)}");
        }
    }

    /// <summary>Binds this Blocker's ML-DSA key on chain once (retried every 10 minutes until the chain has it).</summary>
    public sealed class NodePqBindingService : BackgroundService
    {
        private readonly NodeConfig _config;
        private readonly Social.SocialIndexService _social;
        private readonly IHttpClientFactory _http;
        private readonly ILogger<NodePqBindingService> _log;

        public NodePqBindingService(NodeConfig config, Social.SocialIndexService social, IHttpClientFactory http, ILogger<NodePqBindingService> log) =>
            (_config, _social, _http, _log) = (config, social, http, log);

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            if (string.IsNullOrWhiteSpace(_config.NodePrivateKey)) return;
            var key = new Key(Convert.FromHexString(_config.NodePrivateKey));
            var dsa = NodePq.Dsa(key);
            await Task.Delay(TimeSpan.FromSeconds(30), ct);
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    var bound = _social.Read(i => i.Binding(key.PubKey.ToHex()));
                    if (bound?.Dsa == dsa) { _log.LogInformation("Node ML-DSA key bound on chain ({Hash})", SystemPq.Hash(dsa)); return; }
                    if (bound != null) { _log.LogError("This node's key bound another ML-DSA key on chain; it cannot be replaced"); return; }
                    var (ok, detail) = await NodePq.BindAsync(_http.CreateClient(), _config.CentralEndpoint.ToString(), key, ct);
                    _log.LogInformation("Node ML-DSA binding sent: {Ok} {Detail}", ok, detail.Length > 200 ? detail[..200] : detail);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _log.LogWarning("Node ML-DSA binding failed: {Error}", ex.Message);
                }
                await Task.Delay(TimeSpan.FromMinutes(10), ct);
            }
        }
    }
}
