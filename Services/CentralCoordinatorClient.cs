using Microsoft.Extensions.Logging;
using System;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;
using Deltanium.Blocker.Core;

namespace Deltanium.Blocker.Services
{
    public class CentralCoordinatorClient
    {
        private readonly NodeConfig _config;
        private readonly ILogger<CentralCoordinatorClient> _logger;
        private readonly HttpClient _httpClient = new();

        public CentralCoordinatorClient(NodeConfig config, ILogger<CentralCoordinatorClient> logger)
        {
            _config = config;
            _logger = logger;
        }

        /// <summary>What a Block Creator signs to ask for the slot after its tip (network-scoped like every node signature).</summary>
        public static string SlotRequestMessage(string publicKey, long tipHeight, string tipId, long timestamp) =>
            $"BLOCK_SLOT_REQUEST|{publicKey.Trim()}|{tipHeight}|{tipId}|{timestamp}";

        /// <summary>What the creator's ML-DSA key signs (SystemPq): the request and the hash of that key, so Central binds
        /// it to the creator.</summary>
        public static string SlotRequestPqMessage(string slotRequestMessage, string dsa) => slotRequestMessage + "|dsa:" + SystemPq.Hash(dsa);

        /// <param name="tipHeight">This node's chain tip: Central grants one slot per height, for the block after it.</param>
        public async Task<CentralAuthorization?> RequestBlockSlotAsync(long? tipHeight = null, string? tipId = null)
        {
            var baseUrl = _config.CentralEndpoint.ToString().TrimEnd('/');
            object body = new { blockerPubKey = _config.NodePublicKey };
            if (tipHeight != null && !string.IsNullOrEmpty(tipId))
            {
                var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                string? sig = null, dsa = null, pqSig = null;
                try
                {
                    var key = new NBitcoin.Key(Convert.FromHexString(_config.NodePrivateKey));
                    var hash = System.Security.Cryptography.SHA256.HashData(
                        Encoding.UTF8.GetBytes(NetworkScope.Scope(SlotRequestMessage(_config.NodePublicKey, tipHeight.Value, tipId, ts))));
                    sig = Convert.ToBase64String(key.Sign(new NBitcoin.uint256(hash)).ToDER());
                    dsa = SystemPq.PublicKey(_config.NodePrivateKey);
                    pqSig = SystemPq.Sign(_config.NodePrivateKey,
                        SlotRequestPqMessage(SlotRequestMessage(_config.NodePublicKey, tipHeight.Value, tipId, ts), dsa));
                }
                catch (Exception ex) { _logger.LogWarning("[COORDINATOR] Cannot sign the slot request: {Error}", ex.Message); }
                body = new { blockerPubKey = _config.NodePublicKey, tipHeight, tipId, timestamp = ts, signature = sig, dsa, pqSignature = pqSig };
            }
            var requestBody = JsonSerializer.Serialize(body);
            try
            {
                var resp = await _httpClient.PostAsync($"{baseUrl}/api/blockcreatornode/block-slot",
                    new StringContent(requestBody, Encoding.UTF8, "application/json"));
                if (!resp.IsSuccessStatusCode)
                {
                    _logger.LogWarning("[COORDINATOR] Block-slot request failed: {StatusCode}", resp.StatusCode);
                    return null;
                }
                var json = await resp.Content.ReadAsStringAsync();
                var options = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
                var response = JsonSerializer.Deserialize<BlockSlotResponse>(json, options);
                if (response?.Payload == null || string.IsNullOrWhiteSpace(response.Signature))
                {
                    _logger.LogWarning("[COORDINATOR] Invalid block-slot response.");
                    return null;
                }
                var p = response.Payload;
                var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                if (now < p.IssuedAt || now > p.ExpiresAt)
                {
                    _logger.LogWarning("[COORDINATOR] Block-slot expired or not yet valid. IssuedAt={IssuedAt}, ExpiresAt={ExpiresAt}", p.IssuedAt, p.ExpiresAt);
                    return null;
                }
                if (!p.Granted)
                {
                    _logger.LogDebug("[COORDINATOR] Block slot not granted for this node.");
                    return null;
                }
                if (!string.Equals(p.BlockerPubKey, _config.NodePublicKey, StringComparison.OrdinalIgnoreCase))
                {
                    _logger.LogWarning("[COORDINATOR] Block-slot BlockerPubKey mismatch.");
                    return null;
                }
                var toSign = $"BLOCK_SLOT|{p.BlockerPubKey}|{p.IssuedAt}|{p.ExpiresAt}|{p.Nonce}|{p.Granted}";
                if (!string.IsNullOrEmpty(p.LedgerRoot))
                    toSign += $"|{p.LedgerAnchorSeq}|{p.LedgerRoot}|{p.BalancesRoot}";
                if (!string.IsNullOrEmpty(p.PreviousId))
                {
                    // A bound slot must be for the block after the tip we asked from.
                    if (tipHeight == null || p.SlotHeight != tipHeight + 1 || p.PreviousId != tipId)
                    {
                        _logger.LogWarning("[COORDINATOR] Block slot is for height {Height} after {Prev}, not after our tip {Tip}.", p.SlotHeight, p.PreviousId, tipHeight);
                        return null;
                    }
                    toSign += Block.SlotParent(p.SlotHeight, p.PreviousId);
                }
                var pubKeyToUse = string.IsNullOrWhiteSpace(_config.CentralApiPublicKey) ? response.CentralPublicKey : _config.CentralApiPublicKey;
                if (string.IsNullOrWhiteSpace(pubKeyToUse))
                {
                    _logger.LogWarning("[COORDINATOR] No Central public key to verify block-slot signature.");
                    return null;
                }
                if (!string.IsNullOrWhiteSpace(_config.CentralApiPublicKey) && !string.Equals(response.CentralPublicKey, _config.CentralApiPublicKey, StringComparison.OrdinalIgnoreCase))
                {
                    _logger.LogWarning("[COORDINATOR] Block-slot response CentralPublicKey does not match trusted key.");
                    return null;
                }
                if (!SignatureVerifier.Verify(pubKeyToUse, toSign, response.Signature))
                {
                    _logger.LogWarning("[COORDINATOR] Invalid block-slot signature.");
                    return null;
                }
                var myDsa = SystemPq.PublicKey(_config.NodePrivateKey);
                if (SystemPq.Check("Central's block slot", SystemPq.CentralDsa, Block.SlotPqMessage(toSign, myDsa), response.PqSignature,
                        Math.Max(p.IssuedAt, now)) is { } pqError)
                {
                    _logger.LogWarning("[COORDINATOR] {Error}.", pqError);
                    return null;
                }
                return new CentralAuthorization(response.Signature, response.CentralPublicKey ?? string.Empty,
                    p.LedgerAnchorSeq, p.LedgerRoot, p.BalancesRoot, p.IssuedAt, p.ExpiresAt, p.Nonce,
                    p.SlotHeight, string.IsNullOrEmpty(p.PreviousId) ? null : p.PreviousId, response.PqSignature);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "[COORDINATOR] Block-slot request error: {Message}", ex.Message);
                return null;
            }
        }

        public Task ReportInvalidBlockAsync(Block block, string reason)
        {
            _logger.LogWarning($"[COORDINATOR] Report invalid block {block.Id}: {reason}");
            return Task.CompletedTask;
        }

        private class BlockSlotPayload
        {
            public string BlockerPubKey { get; set; } = string.Empty;
            public long IssuedAt { get; set; }
            public long ExpiresAt { get; set; }
            public string Nonce { get; set; } = string.Empty;
            public bool Granted { get; set; }
            public long LedgerAnchorSeq { get; set; }
            public string? LedgerRoot { get; set; }
            public string? BalancesRoot { get; set; }
            public long SlotHeight { get; set; }
            public string? PreviousId { get; set; }
        }

        private class BlockSlotResponse
        {
            public BlockSlotPayload Payload { get; set; } = new BlockSlotPayload();
            public string Signature { get; set; } = string.Empty;
            [JsonPropertyName("centralPublicKey")]
            public string CentralPublicKey { get; set; } = string.Empty;
            /// <summary>Central's ML-DSA signature over the slot and the hash of this creator's ML-DSA key (SystemPq).</summary>
            public string? PqSignature { get; set; }
        }
    }
}
