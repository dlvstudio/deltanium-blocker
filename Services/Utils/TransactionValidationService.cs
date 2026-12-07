using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Deltanium.Blocker.Core;
using Deltanium.Blocker.Core.Models;
using Deltanium.Blocker.Services;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Logging;

namespace Deltanium.Blocker.Services.Utils
{
    public class TransactionValidationService
    {
        private readonly ILogger<TransactionValidationService> _logger;
        private readonly string? _trustedCentralPublicKey;
        private readonly string? _trustedSuperAdminPublicKey;

        /// <summary>
        /// LEDGER_AUTH_CHECK: enforce (default) refuses LedgerRows that take a user's D without that user's signature;
        /// warn only logs; off skips the check. Rows booked before LEDGER_AUTH_SINCE are exempt (history from before the
        /// rule); by default the moment Central stopped booking unsigned debits on each network.
        /// </summary>
        public string LedgerAuthMode { get; set; } =
            (Environment.GetEnvironmentVariable("LEDGER_AUTH_CHECK") ?? "enforce").Trim().ToLowerInvariant();
        public static string DefaultLedgerAuthSince =>
            Deltanium.Blocker.Core.NetworkScope.Id == "deltanium-test" ? "2026-11-30T14:00:00Z" : "2026-12-01T00:00:00Z";
        public DateTime? LedgerAuthSince { get; set; } =
            DateTime.TryParse(Environment.GetEnvironmentVariable("LEDGER_AUTH_SINCE") ?? DefaultLedgerAuthSince,
                System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out var since)
                ? since : null;
        /// <summary>Signature already paid for another window? (set from the chain ledger; null skips the replay check)</summary>
        public Func<string, long, bool>? LedgerAuthUsedBefore { get; set; }

        /// <summary>
        /// The chain around a window (balances before it, TopUps, block creators, held redemptions), given the window and
        /// txs that come before it but are not in the chain yet (earlier txs of the same block). Null: system-account
        /// rules are not checked (tests that only cover user signatures).
        /// </summary>
        public Func<long, IEnumerable<Transaction>, Ledger.LedgerContext>? LedgerContextFor { get; set; }

        /// <summary>The ML-DSA key a public key bound on chain (from the social index); null skips the ML-DSA rule.</summary>
        public Func<string, DsaBinding?>? DsaBindingFor { get; set; }

        /// <summary>Whether a KeyRotation may happen given the chain (from the social index); null refuses every rotation.</summary>
        public Func<Social.SocialContent, string?>? RotationCheck { get; set; }

        /// <summary>PQ_SIGNATURE_CHECK: enforce (default), warn or off. See <see cref="PqBinding"/>.</summary>
        public string PqMode { get; set; } = PqBinding.Mode;

        /// <summary>PQ_REQUIRED_SINCE: from when every key must have bound an ML-DSA key to move D or send social txs.</summary>
        public DateTime? PqRequiredSince { get; set; } = PqBinding.RequiredSince;

        private Func<string, DsaBinding?>? PqLookup => PqMode == "off" ? null : DsaBindingFor;

        /// <summary>Applies the ML-DSA rule to one signed request; in warn mode a failure is only logged.</summary>
        private string? PqError(string txId, string signer, string message, string timestamp, string? pqSignature, string? selfDsa = null)
        {
            var lookup = PqLookup;
            if (lookup == null) return null;
            var err = PqBinding.Check(lookup(signer), message, timestamp, pqSignature, selfDsa, PqRequiredSince);
            if (err == null || PqMode == "enforce") return err;
            _logger.LogWarning("Tx {TxId} (PQ warn mode): {Error}", txId, err);
            return null;
        }

        /// <summary>A Follow, Unfollow or ProfileUpdate: the signed request (<see cref="Social.SocialTx.TryRead"/>) and, for a
        /// key with a bound ML-DSA key, its ML-DSA signature; the bound key cannot be replaced.</summary>
        public bool ValidateSocial(string txId, TransactionType type, string from, JsonElement data, string signPayload, string signature,
            out string error)
        {
            if (!Social.SocialTx.TryRead(txId, type, from, data, signPayload, signature, out var c, out error)) return false;
            if (PqError(txId, from, c!.Message, c.Timestamp, c.PqSignature, c.Profile?.Dsa) is { } pq) { error = pq; return false; }
            if (type == TransactionType.KeyRotation)
            {
                // Always needs the old key's ML-DSA signature (whatever PQ_REQUIRED_SINCE says) and the successor's consent.
                if (RotationCheck?.Invoke(c) is { } why || (RotationCheck == null && (why = "key rotation is not available on this node") != null))
                { error = why; return false; }
                if (DsaBindingFor?.Invoke(from) is not { } own || !PqSignature.Verify(own.Dsa, c.Message, c.PqSignature))
                { error = "a KeyRotation needs the old key's ML-DSA signature (auth.pqSignature)"; return false; }
            }
            if (c.Profile?.Dsa is { } dsa && PqLookup?.Invoke(from) is { } bound && bound.Dsa != dsa)
            {
                error = "this key already bound another ML-DSA key; it cannot be replaced";
                return false;
            }
            return true;
        }

        /// <summary>A Transfer or Donate mirrored on chain: the ML-DSA rule for its carried request (data.auth).</summary>
        public bool ValidateValuePq(string txId, string from, JsonElement data, out string error)
        {
            error = "";
            if (PqLookup == null || data.ValueKind != JsonValueKind.Object || !data.TryGetProperty("auth", out var a) || a.ValueKind != JsonValueKind.Object)
                return true;
            string A(string n) => a.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
            var message = Ledger.BalanceCheckService.SignedMessage(A("method"), A("path"), A("timestamp"), A("body"));
            error = PqError(txId, from, message, A("timestamp"), A("pqSignature") is { Length: > 0 } pq ? pq : null) ?? "";
            return error.Length == 0;
        }

        /// <summary>
        /// LEDGER_SYSTEM_SINCE: from when D leaving a system account (issuance, fund, ops, pools, redemption hold) must be
        /// backed on chain, and no account may go below zero. Earlier rows are history.
        /// </summary>
        public DateTime? LedgerSystemSince { get; set; } =
            DateTime.TryParse(Environment.GetEnvironmentVariable("LEDGER_SYSTEM_SINCE") ?? "2026-12-01T04:00:00Z",
                System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out var sys)
                ? sys : null;

        public TransactionValidationService(
            ILogger<TransactionValidationService> logger,
            string? trustedCentralPublicKey = null,
            string? trustedSuperAdminPublicKey = null)
        {
            _logger = logger;
            _trustedCentralPublicKey = string.IsNullOrWhiteSpace(trustedCentralPublicKey) ? null : trustedCentralPublicKey.Trim();
            _trustedSuperAdminPublicKey = string.IsNullOrWhiteSpace(trustedSuperAdminPublicKey) ? null : trustedSuperAdminPublicKey.Trim();
        }

        public bool ValidateStorageOperation(BlockerTxRequest req, out string error)
        {
            error = string.Empty;
            if (req.Data.ValueKind == JsonValueKind.Undefined || req.Data.ValueKind == JsonValueKind.Null)
            {
                error = "Missing StorageOperation data";
                _logger.LogWarning("Validation failed for tx {TxId}: {Error}", req.Id, error);
                return false;
            }

            if (!req.Data.TryGetProperty("contract", out var contractElement))
            {
                error = "Missing contract in StorageOperation data";
                _logger.LogWarning("Validation failed for tx {TxId}: {Error}", req.Id, error);
                return false;
            }

            // New envelope format: { hash, appSignature, storageNodeSignature, content }
            if (contractElement.TryGetProperty("content", out var contentElement))
            {
                return ValidateEnvelopeContract(req, contractElement, contentElement, out error);
            }

            var options = new JsonSerializerOptions { PropertyNameCaseInsensitive = true, NumberHandling = JsonNumberHandling.AllowReadingFromString };
            StorageContract? contract;
            try
            {
                contract = JsonSerializer.Deserialize<StorageContract>(contractElement.GetRawText(), options);
            }
            catch (Exception ex)
            {
                error = $"Invalid contract payload: {ex.Message}";
                _logger.LogError(ex, "Validation failed for tx {TxId}: {Error}", req.Id, error);
                return false;
            }

            if (contract == null)
            {
                error = "Invalid contract payload";
                _logger.LogWarning("Validation failed for tx {TxId}: {Error}", req.Id, error);
                return false;
            }

            if (!string.Equals(req.From, contract.AppPublicKey, StringComparison.OrdinalIgnoreCase))
            {
                error = "StorageOperation from must match contract app public key";
                _logger.LogWarning("Validation failed for tx {TxId}: {Error}", req.Id, error);
                return false;
            }

            if (!string.Equals(req.To ?? string.Empty, contract.StorageNodePublicKey, StringComparison.OrdinalIgnoreCase))
            {
                error = "StorageOperation to must match contract storage node public key";
                _logger.LogWarning("Validation failed for tx {TxId}: {Error}", req.Id, error);
                return false;
            }

            if (!contract.IsValidNow())
            {
                error = "Contract is not active or valid now";
                _logger.LogWarning("Validation failed for tx {TxId}: {Error}", req.Id, error);
                return false;
            }

            // New path: sign on contract hash (V2)
            if (!string.IsNullOrWhiteSpace(contract.ContractHash))
            {
                if (!SignatureVerifier.Verify(contract.AppPublicKey, contract.ContractHash, contract.AppSignature))
                {
                    error = "Invalid contract app signature";
                    _logger.LogWarning("Validation failed for tx {TxId}: {Error}", req.Id, error);
                    return false;
                }
                return true;
            }

            // Legacy path: sign on message (messageToSign)
            var expectedMessage = BuildContractMessage(contract);
            if (string.IsNullOrWhiteSpace(expectedMessage) ||
                !string.Equals(expectedMessage, contract.MessageToSign, StringComparison.Ordinal))
            {
                error = "Contract message does not match expected format";
                _logger.LogWarning("Validation failed for tx {TxId}: {Error}", req.Id, error);
                return false;
            }
            if (!SignatureVerifier.Verify(contract.AppPublicKey, contract.MessageToSign, contract.AppSignature))
            {
                error = "Invalid contract app signature";
                _logger.LogWarning("Validation failed for tx {TxId}: {Error}", req.Id, error);
                return false;
            }
            return true;
        }

        /// <summary>
        /// Validate contract in envelope format: { hash, appSignature, storageNodeSignature, content }.
        /// Hash = SHA256(canonical(content)); both parties sign the hash.
        /// </summary>
        private bool ValidateEnvelopeContract(BlockerTxRequest req, JsonElement contractElement, JsonElement contentElement, out string error)
        {
            error = string.Empty;
            var hash = contractElement.TryGetProperty("hash", out var h) ? h.GetString() : contractElement.TryGetProperty("contractHash", out var ch) ? ch.GetString() : null;
            var appSignature = contractElement.TryGetProperty("appSignature", out var asig) ? asig.GetString() : null;
            var storageNodeSignature = contractElement.TryGetProperty("storageNodeSignature", out var ssig) ? ssig.GetString() : null;
            if (string.IsNullOrWhiteSpace(hash) || string.IsNullOrWhiteSpace(appSignature) || string.IsNullOrWhiteSpace(storageNodeSignature))
            {
                error = "Envelope contract must have hash, appSignature, and storageNodeSignature";
                _logger.LogWarning("Validation failed for tx {TxId}: {Error}", req.Id, error);
                return false;
            }
            // Only these two content fields are required for signature verification and from/to matching; rest of content is opaque.
            if (!contentElement.TryGetProperty("appPublicKey", out var apEl) || !contentElement.TryGetProperty("storageNodePublicKey", out var spEl))
            {
                error = "Contract content must have appPublicKey and storageNodePublicKey";
                _logger.LogWarning("Validation failed for tx {TxId}: {Error}", req.Id, error);
                return false;
            }
            var appPublicKey = apEl.GetString();
            var storageNodePublicKey = spEl.GetString();
            if (string.IsNullOrWhiteSpace(appPublicKey) || string.IsNullOrWhiteSpace(storageNodePublicKey))
            {
                error = "Contract content appPublicKey and storageNodePublicKey must be non-empty";
                _logger.LogWarning("Validation failed for tx {TxId}: {Error}", req.Id, error);
                return false;
            }
            if (!SignatureVerifier.Verify(appPublicKey, hash, appSignature))
            {
                error = "Invalid contract app signature";
                _logger.LogWarning("Validation failed for tx {TxId}: {Error}", req.Id, error);
                return false;
            }
            if (!SignatureVerifier.Verify(storageNodePublicKey, hash, storageNodeSignature))
            {
                error = "Invalid contract storage node signature";
                _logger.LogWarning("Validation failed for tx {TxId}: {Error}", req.Id, error);
                return false;
            }
            // The Store's ML-DSA half (system context) over the hash, once the Store has bound its ML-DSA key and the
            // contract was made after that (older contracts, signed before the binding, still resubmit).
            if (StorePqError(storageNodePublicKey, hash, contractElement, contentElement, req.Timestamp) is { } storePq)
            {
                error = "Contract: " + storePq;
                _logger.LogWarning("Validation failed for tx {TxId}: {Error}", req.Id, error);
                return false;
            }
            if (!string.Equals(req.From, appPublicKey, StringComparison.OrdinalIgnoreCase))
            {
                error = "StorageOperation from must match contract app public key";
                _logger.LogWarning("Validation failed for tx {TxId}: {Error}", req.Id, error);
                return false;
            }
            if (!string.Equals(req.To ?? string.Empty, storageNodePublicKey, StringComparison.OrdinalIgnoreCase))
            {
                error = "StorageOperation to must match contract storage node public key";
                _logger.LogWarning("Validation failed for tx {TxId}: {Error}", req.Id, error);
                return false;
            }
            // A paid month (TimeFixed, at most 32 days): the fee in it is what the owner paid this Store. So the hash must
            // be the content's own (nothing in it, the fee included, changed after signing), and Central must have
            // signed it too: Central checked the fee and moved the D from the owner to the Store. Older contract shapes
            // (open-ended, yearly) keep the two-signature rule.
            if (IsMonthlyContract(contentElement))
            {
                if (!ContentHashMatches(contentElement, hash))
                {
                    error = "Contract hash does not match its content";
                    _logger.LogWarning("Validation failed for tx {TxId}: {Error}", req.Id, error);
                    return false;
                }
                var centralSignature = contractElement.TryGetProperty("centralSignature", out var csig) && csig.ValueKind == JsonValueKind.String
                    ? csig.GetString() : null;
                if (string.IsNullOrWhiteSpace(_trustedCentralPublicKey) || string.IsNullOrWhiteSpace(centralSignature) ||
                    !SignatureVerifier.Verify(_trustedCentralPublicKey, hash, centralSignature))
                {
                    error = "Monthly contract needs Central's signature (fee checked and paid)";
                    _logger.LogWarning("Validation failed for tx {TxId}: {Error}", req.Id, error);
                    return false;
                }
                var centralPq = contractElement.TryGetProperty("centralPqSignature", out var cpq) && cpq.ValueKind == JsonValueKind.String
                    ? cpq.GetString() : null;
                if (SystemPq.Check("Central", SystemPq.CentralDsa, hash, centralPq, req.Timestamp) is { } pqContract)
                {
                    error = "Monthly contract: " + pqContract;
                    _logger.LogWarning("Validation failed for tx {TxId}: {Error}", req.Id, error);
                    return false;
                }
            }
            return true;
        }

        public string? StorePqError(string storePublicKey, string hash, JsonElement contractElement, JsonElement contentElement, long txTimestamp)
        {
            if (DsaBindingFor?.Invoke(storePublicKey) is not { } b) return null;
            var made = ContentLong(contentElement, "createdAtUnix") ?? txTimestamp;
            if (made < b.BoundAt) return null;
            var pq = contractElement.TryGetProperty("storageNodePqSignature", out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;
            return SystemPq.Check("the Store", b.Dsa, hash, pq, made);
        }

        private static long? ContentLong(JsonElement content, string name) =>
            !content.TryGetProperty(name, out var v) ? null
            : v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var n) ? n
            : v.ValueKind == JsonValueKind.String && long.TryParse(v.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var m) ? m
            : null;

        /// <summary>A paid month: TimeFixed, start..end at most 32 days.</summary>
        public static bool IsMonthlyContract(JsonElement content) =>
            content.ValueKind == JsonValueKind.Object &&
            content.TryGetProperty("contractType", out var t) && t.ValueKind == JsonValueKind.String &&
            string.Equals(t.GetString(), "TimeFixed", StringComparison.OrdinalIgnoreCase) &&
            ContentLong(content, "startDateUnix") is { } start && ContentLong(content, "endDateUnix") is { } end &&
            end > start && end - start <= 32L * 86400;

        /// <summary>
        /// The Store's canonical hash of the content (sorted keys, numbers as numbers, totalFee an F10 string, fileIds
        /// sorted). The Store hashes while the status is still PendingAppApproval and submits it as Active: either matches.
        /// </summary>
        public static bool ContentHashMatches(JsonElement content, string hash)
        {
            string Canonical(string status)
            {
                var sb = new StringBuilder("{");
                var first = true;
                foreach (var p in content.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal))
                {
                    if (!first) sb.Append(',');
                    first = false;
                    sb.Append(JsonSerializer.Serialize(p.Name)).Append(':');
                    if (p.Name == "status") sb.Append(JsonSerializer.Serialize(status));
                    else if (p.Name is "createdAtUnix" or "startDateUnix" or "endDateUnix" or "totalFileSize")
                        sb.Append(ContentLong(content, p.Name)?.ToString(CultureInfo.InvariantCulture) ?? "null");
                    else if (p.Name == "fileIds" && p.Value.ValueKind == JsonValueKind.Array)
                        sb.Append(JsonSerializer.Serialize(p.Value.EnumerateArray().Select(x => x.GetString() ?? "").OrderBy(x => x, StringComparer.Ordinal).ToList()));
                    else if (p.Value.ValueKind == JsonValueKind.String) sb.Append(JsonSerializer.Serialize(p.Value.GetString()));
                    else sb.Append(p.Value.GetRawText());
                }
                return sb.Append('}').ToString();
            }
            var current = content.TryGetProperty("status", out var st) && st.ValueKind == JsonValueKind.String ? st.GetString() ?? "" : "";
            return new[] { current, "PendingAppApproval", "Active" }.Distinct()
                .Any(s => string.Equals(ComputeSha256Hex(Canonical(s)), hash, StringComparison.OrdinalIgnoreCase));
        }

        /// <summary>Build canonical JSON string from content JsonElement (alphabetical keys). Must match Store serialization.</summary>
        private static string BuildCanonicalJsonFromContent(JsonElement content)
        {
            var props = content.EnumerateObject().OrderBy(p => p.Name).ToList();
            var sb = new StringBuilder();
            sb.Append('{');
            for (var i = 0; i < props.Count; i++)
            {
                if (i > 0) sb.Append(',');
                sb.Append('"').Append(props[i].Name).Append("\":").Append(props[i].Value.GetRawText());
            }
            sb.Append('}');
            return sb.ToString();
        }

        private static string ComputeSha256Hex(string text)
        {
            var bytes = Encoding.UTF8.GetBytes(text);
            var hash = SHA256.HashData(bytes);
            return Convert.ToHexString(hash).ToLowerInvariant();
        }

        public string BuildContractMessage(StorageContract contract)
        {
            var feeString = contract.TotalFee.ToString("F10", CultureInfo.InvariantCulture);
            if (string.Equals(contract.ContractType, "TimeFixed", StringComparison.OrdinalIgnoreCase))
            {
                if (!contract.EndDateUnix.HasValue)
                {
                    _logger.LogWarning("BuildContractMessage failed: TimeFixed contract is missing EndDateUnix.");
                    return string.Empty;
                }
                return $"TimeFixed|{contract.StartDateUnix}|{contract.EndDateUnix.Value}|{contract.AppPublicKey}|{contract.StorageNodePublicKey}|{feeString}|{contract.TotalFileSize}";
            }

            if (string.Equals(contract.ContractType, "OpenEnded", StringComparison.OrdinalIgnoreCase))
            {
                return $"OpenEnded|{contract.StartDateUnix}|{contract.AppPublicKey}|{contract.StorageNodePublicKey}|{feeString}|{contract.TotalFileSize}";
            }

            _logger.LogWarning("BuildContractMessage failed: Unknown contract type {ContractType}.", contract.ContractType);
            return string.Empty;
        }

        /// <summary>
        /// TopUp: From must be Central; Central signs SignPayload; Super Admin also signs SignPayload.
        /// Data must include orderId and dCredited. Credit application stays on Central wallet ledger after accept.
        /// </summary>
        public bool ValidateTopUp(BlockerTxRequest req, out string error)
        {
            error = string.Empty;

            if (string.IsNullOrWhiteSpace(_trustedCentralPublicKey))
            {
                error = "Central public key not configured on blocker";
                return false;
            }
            if (string.IsNullOrWhiteSpace(_trustedSuperAdminPublicKey))
            {
                error = "Super Admin public key not configured on blocker (SUPER_ADMIN_PUBLIC_KEY)";
                return false;
            }
            if (string.IsNullOrWhiteSpace(req.To))
            {
                error = "TopUp requires To (buyer public key)";
                return false;
            }
            if (!string.Equals(req.From?.Trim(), _trustedCentralPublicKey, StringComparison.OrdinalIgnoreCase))
            {
                error = "TopUp From must be Central public key";
                return false;
            }
            if (string.IsNullOrWhiteSpace(req.SignPayload) || string.IsNullOrWhiteSpace(req.Signature))
            {
                error = "TopUp requires SignPayload and Signature (Central)";
                return false;
            }
            if (string.IsNullOrWhiteSpace(req.SuperAdminSignature))
            {
                error = "TopUp requires SuperAdminSignature";
                return false;
            }
            if (req.Data.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null)
            {
                error = "TopUp requires data";
                return false;
            }
            if (!req.Data.TryGetProperty("orderId", out var orderIdEl) ||
                string.IsNullOrWhiteSpace(orderIdEl.GetString()))
            {
                error = "TopUp data.orderId required";
                return false;
            }
            if (!req.Data.TryGetProperty("dCredited", out var creditedEl))
            {
                error = "TopUp data.dCredited required";
                return false;
            }
            if (creditedEl.ValueKind == JsonValueKind.Number)
            {
                if (!creditedEl.TryGetDecimal(out var amt) || amt <= 0)
                {
                    error = "TopUp data.dCredited must be positive";
                    return false;
                }
            }
            else if (!decimal.TryParse(creditedEl.GetString(), NumberStyles.Any, CultureInfo.InvariantCulture, out var amtStr) || amtStr <= 0)
            {
                error = "TopUp data.dCredited must be positive";
                return false;
            }

            if (!string.Equals(req.Id?.Trim(), orderIdEl.GetString()?.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                error = "TopUp Id must equal data.orderId";
                return false;
            }

            if (!SignatureVerifier.Verify(_trustedCentralPublicKey, req.SignPayload, req.Signature))
            {
                error = "Invalid Central signature on TopUp";
                return false;
            }
            if (!SignatureVerifier.Verify(_trustedSuperAdminPublicKey, req.SignPayload, req.SuperAdminSignature))
            {
                error = "Invalid Super Admin signature on TopUp";
                return false;
            }
            if ((SystemPq.Check("Central", SystemPq.CentralDsa, req.SignPayload, req.PqSignature, req.Timestamp)
                 ?? SystemPq.Check("Super Admin", SystemPq.SuperAdminDsa, req.SignPayload, req.SuperAdminPqSignature, req.Timestamp)) is { } pq)
            {
                error = "TopUp: " + pq;
                return false;
            }

            return true;
        }

        public const int StorageTermMaxEntries = 500;

        public static string StorageTermHash(string terms) =>
            Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(terms))).ToLowerInvariant();

        public static string StorageTermSignPayload(string id, long timestamp, string terms) =>
            $"STORAGETERM|{id}|{timestamp}|{StorageTermHash(terms)}";

        /// <summary>StorageTerm: from Central, signed by Central over a payload that binds the id, time and every entry.</summary>
        public bool ValidateStorageTerm(BlockerTxRequest req, out string error)
        {
            error = string.Empty;
            if (string.IsNullOrWhiteSpace(_trustedCentralPublicKey))
            {
                error = "Central public key not configured on blocker";
                return false;
            }
            if (!string.Equals(req.From?.Trim(), _trustedCentralPublicKey, StringComparison.OrdinalIgnoreCase))
            {
                error = "StorageTerm From must be Central public key";
                return false;
            }
            if (req.Data.ValueKind != JsonValueKind.Object || !req.Data.TryGetProperty("terms", out var termsEl) ||
                termsEl.ValueKind != JsonValueKind.String)
            {
                error = "StorageTerm requires data.terms (JSON string)";
                return false;
            }
            var terms = termsEl.GetString() ?? "";
            if (req.Timestamp <= 0 || req.SignPayload != StorageTermSignPayload(req.Id, req.Timestamp, terms))
            {
                error = "StorageTerm SignPayload does not match id, timestamp and terms";
                return false;
            }
            if (!SignatureVerifier.Verify(_trustedCentralPublicKey, req.SignPayload, req.Signature))
            {
                error = "Invalid Central signature on StorageTerm";
                return false;
            }
            if (SystemPq.Check("Central", SystemPq.CentralDsa, req.SignPayload, req.PqSignature, req.Timestamp) is { } pqTerm)
            {
                error = "StorageTerm: " + pqTerm;
                return false;
            }
            try
            {
                using var doc = JsonDocument.Parse(terms);
                if (doc.RootElement.ValueKind != JsonValueKind.Array || doc.RootElement.GetArrayLength() == 0 ||
                    doc.RootElement.GetArrayLength() > StorageTermMaxEntries)
                {
                    error = $"StorageTerm terms must be an array of 1..{StorageTermMaxEntries} entries";
                    return false;
                }
                foreach (var t in doc.RootElement.EnumerateArray())
                {
                    if (t.ValueKind != JsonValueKind.Object ||
                        !t.TryGetProperty("fileId", out var f) || f.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(f.GetString()) ||
                        !t.TryGetProperty("status", out var st) || st.ValueKind != JsonValueKind.String ||
                        !t.TryGetProperty("paidUntil", out var pu) || !pu.TryGetInt64(out _) ||
                        !t.TryGetProperty("deleteAfter", out var da) || !da.TryGetInt64(out _))
                    {
                        error = "StorageTerm entry needs fileId, status, paidUntil, deleteAfter";
                        return false;
                    }
                }
            }
            catch (JsonException)
            {
                error = "StorageTerm terms is not valid JSON";
                return false;
            }
            return true;
        }

        public const int LedgerRowsMaxPerPart = 500;

        public static string LedgerRowsSignPayload(string id, long timestamp, long anchorSeq, long part, long parts, string rows) =>
            $"LEDGERROWS|{id}|{timestamp}|{anchorSeq}|{part}|{parts}|{StorageTermHash(rows)}";

        /// <summary>LedgerRows: from Central, signed over a payload that binds the window, the part and every row.
        /// Whether the rows are Central's real ledger is checked later against the anchor in the chain.</summary>
        public bool ValidateLedgerRows(BlockerTxRequest req, out string error) => ValidateLedgerRows(req, out error, null);

        public bool ValidateLedgerRows(BlockerTxRequest req, out string error, IEnumerable<Transaction>? earlierInBlock)
        {
            error = string.Empty;
            if (string.IsNullOrWhiteSpace(_trustedCentralPublicKey))
            {
                error = "Central public key not configured on blocker";
                return false;
            }
            if (!string.Equals(req.From?.Trim(), _trustedCentralPublicKey, StringComparison.OrdinalIgnoreCase))
            {
                error = "LedgerRows From must be Central public key";
                return false;
            }
            if (req.Data.ValueKind != JsonValueKind.Object ||
                !req.Data.TryGetProperty("anchorSeq", out var seqEl) || !seqEl.TryGetInt64(out var seq) || seq <= 0 ||
                !req.Data.TryGetProperty("part", out var partEl) || !partEl.TryGetInt64(out var part) ||
                !req.Data.TryGetProperty("parts", out var partsEl) || !partsEl.TryGetInt64(out var parts) ||
                parts < 1 || part < 0 || part >= parts ||
                !req.Data.TryGetProperty("rows", out var rowsEl) || rowsEl.ValueKind != JsonValueKind.String)
            {
                error = "LedgerRows requires data.anchorSeq, part, parts and rows (JSON string)";
                return false;
            }
            var rows = rowsEl.GetString() ?? "";
            if (req.Timestamp <= 0 || req.SignPayload != LedgerRowsSignPayload(req.Id, req.Timestamp, seq, part, parts, rows))
            {
                error = "LedgerRows SignPayload does not match id, timestamp, window and rows";
                return false;
            }
            if (!SignatureVerifier.Verify(_trustedCentralPublicKey, req.SignPayload, req.Signature))
            {
                error = "Invalid Central signature on LedgerRows";
                return false;
            }
            if (SystemPq.Check("Central", SystemPq.CentralDsa, req.SignPayload, req.PqSignature, req.Timestamp) is { } pqRows)
            {
                error = "LedgerRows: " + pqRows;
                return false;
            }
            try
            {
                var list = Ledger.ChainLedger.ParseRows(rows);
                if (list.Count > LedgerRowsMaxPerPart)
                {
                    error = $"LedgerRows part holds at most {LedgerRowsMaxPerPart} rows";
                    return false;
                }
                foreach (var r in list)
                {
                    if (string.IsNullOrWhiteSpace(r.Id) || string.IsNullOrWhiteSpace(r.Kind) || string.IsNullOrWhiteSpace(r.At) ||
                        !decimal.TryParse(r.Amount, NumberStyles.Number, CultureInfo.InvariantCulture, out var amount) || amount < 0 ||
                        (string.IsNullOrEmpty(r.From) && string.IsNullOrEmpty(r.To)))
                    {
                        // A 0 D row moves nothing but is part of the anchored LedgerRoot, so it must be accepted as is
                        // (Central booked a few before it started rounding amounts to the 1e-10 unit).
                        error = "LedgerRows row needs id, kind, at, a non-negative amount and an account";
                        return false;
                    }
                }
                if (LedgerAuthMode != "off")
                {
                    Func<string, bool>? used = LedgerAuthUsedBefore == null ? null : sig => LedgerAuthUsedBefore(sig, seq);
                    var authErr = Ledger.LedgerRowAuth.Check(list, LedgerAuthSince, used, PqLookup, PqRequiredSince);
                    if (authErr != null && authErr.Contains("ML-DSA", StringComparison.Ordinal) && PqMode == "warn")
                    {
                        _logger.LogWarning("LedgerRows {TxId} (PQ warn mode): {Error}", req.Id, authErr);
                        authErr = Ledger.LedgerRowAuth.Check(list, LedgerAuthSince, used);
                    }
                    if (authErr == null && LedgerContextFor != null)
                        authErr = Ledger.LedgerSystemRules.Check(list, LedgerSystemSince,
                            LedgerContextFor(seq, earlierInBlock ?? Array.Empty<Transaction>()));
                    if (authErr != null)
                    {
                        if (LedgerAuthMode == "enforce")
                        {
                            error = "LedgerRows: " + authErr;
                            return false;
                        }
                        _logger.LogWarning("LedgerRows {TxId} (warn mode): {Error}", req.Id, authErr);
                    }
                }
            }
            catch (JsonException)
            {
                error = "LedgerRows rows is not valid JSON";
                return false;
            }
            return true;
        }

        /// <summary>
        /// Checks a tx again as it stands in a block another Blocker made: the same rules as at submission, from what the
        /// block carries (data, signature, signed payload). Txs older than <paramref name="strictSince"/> were accepted
        /// under the rules of their time and may lack a stored payload; their failures are only logged.
        /// </summary>
        public bool RevalidateInBlock(Transaction tx, DateTime strictSince, out string error,
            IReadOnlyList<Transaction>? earlierInBlock = null)
        {
            error = string.Empty;
            var strict = DateTimeOffset.FromUnixTimeSeconds(Math.Max(0, tx.Timestamp)).UtcDateTime >= strictSince;
            var ok = Revalidate(tx, out error, earlierInBlock);
            if (ok || strict) return ok;
            _logger.LogInformation("Historical tx {TxId} ({Type}) kept as accepted: {Error}", tx.Id, tx.Type, error);
            error = string.Empty;
            return true;
        }

        private bool Revalidate(Transaction tx, out string error, IReadOnlyList<Transaction>? earlierInBlock)
        {
            error = string.Empty;
            var data = JsonSerializer.SerializeToElement(tx.Data ?? new Dictionary<string, object>());
            var payload = tx.SignPayload ?? string.Empty;
            string Str(string name) => data.ValueKind == JsonValueKind.Object && data.TryGetProperty(name, out var v)
                ? (v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : v.GetRawText()) : "";
            long Num(string name) => long.TryParse(Str(name), NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : -1;
            switch (tx.Type)
            {
                case TransactionType.LedgerRows:
                    if (payload.Length == 0)
                        payload = LedgerRowsSignPayload(tx.Id, tx.Timestamp, Num("anchorSeq"), Num("part"), Num("parts"), Str("rows"));
                    return ValidateLedgerRows(Req(tx, data, payload), out error, earlierInBlock);
                case TransactionType.StorageTerm:
                    if (payload.Length == 0) payload = StorageTermSignPayload(tx.Id, tx.Timestamp, Str("terms"));
                    return ValidateStorageTerm(Req(tx, data, payload), out error);
                case TransactionType.StorageOperation:
                    return ValidateStorageOperation(Req(tx, data, payload), out error);
                case TransactionType.TopUp:
                    if (payload.Length == 0) { error = "TopUp without its signed payload"; return false; }
                    return ValidateTopUp(Req(tx, data, payload), out error);
                case TransactionType.ProfileUpdate:
                case TransactionType.Follow:
                case TransactionType.Unfollow:
                    return ValidateSocial(tx.Id, tx.Type, tx.From, data, payload, tx.Signature, out error);
                default:
                    if (payload.Length == 0) { error = $"{tx.Type} without its signed payload"; return false; }
                    if (!SignatureVerifier.Verify(tx.From, payload, tx.Signature)) { error = "invalid sender signature"; return false; }
                    if (Ledger.BalanceCheckService.ValueTypes.Contains(tx.Type)) return ValidateValuePq(tx.Id, tx.From, data, out error);
                    return true;
            }
        }

        private static BlockerTxRequest Req(Transaction tx, JsonElement data, string payload) =>
            new(tx.Id, tx.Type.ToString(), tx.From, tx.To, data, tx.Timestamp,
                tx.Fee.ToString("F10", CultureInfo.InvariantCulture), tx.Signature, payload, tx.SuperAdminSignature,
                PqSignature: tx.PqSignature, SuperAdminPqSignature: tx.SuperAdminPqSignature);

        public bool VerifyDecision(DecisionResponse response, string expectedTxId, string blockerPubKey)
        {
            var payload = response.Decision;
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            if (now < payload.IssuedAt || now > payload.ExpiresAt)
            {
                _logger.LogWarning("Decision {TxId} rejected: IssuedAt/ExpiresAt out of range. IssuedAt={IssuedAt}, ExpiresAt={ExpiresAt}, Now={Now}", expectedTxId, payload.IssuedAt, payload.ExpiresAt, now);
                return false;
            }
            if (!payload.Selected)
            {
                _logger.LogWarning("Decision {TxId} rejected: Not selected. Selected={Selected}", expectedTxId, payload.Selected);
                return false;
            }
            if (!string.Equals(payload.TxId, expectedTxId, StringComparison.OrdinalIgnoreCase))
            {
                _logger.LogWarning("Decision {TxId} rejected: TxId mismatch. Expected={ExpectedTxId}, Got={ActualTxId}", expectedTxId, payload.TxId, expectedTxId);
                return false;
            }
            if (!string.Equals(payload.BlockerPubKey, blockerPubKey, StringComparison.OrdinalIgnoreCase))
            {
                _logger.LogWarning("Decision {TxId} rejected: BlockerPubKey mismatch. Expected={ExpectedPubKey}, Got={ActualPubKey}", expectedTxId, blockerPubKey, payload.BlockerPubKey);
                return false;
            }

            var toSign = $"DECISION|{payload.TxId}|{payload.BlockerPubKey}|{payload.Selected}|{payload.IssuedAt}|{payload.ExpiresAt}|{payload.Nonce}";
            var pubKeyToUse = _trustedCentralPublicKey ?? response.CentralPublicKey;
            if (string.IsNullOrWhiteSpace(pubKeyToUse))
            {
                _logger.LogWarning("Decision {TxId} rejected: No Central public key (set CENTRAL_API_PUBLIC_KEY or ensure API returns centralPublicKey).", expectedTxId);
                return false;
            }
            if (_trustedCentralPublicKey != null && !string.Equals(response.CentralPublicKey, _trustedCentralPublicKey, StringComparison.OrdinalIgnoreCase))
            {
                _logger.LogWarning("Decision {TxId} rejected: Response CentralPublicKey does not match trusted key.", expectedTxId);
                return false;
            }
            if (!SignatureVerifier.Verify(pubKeyToUse, toSign, response.Signature))
            {
                _logger.LogWarning("Decision {TxId} rejected: Invalid Central API signature.", expectedTxId);
                return false;
            }
            if (SystemPq.Check("Central", SystemPq.CentralDsa, toSign, response.PqSignature, Math.Max(payload.IssuedAt, now)) is { } pq)
            {
                _logger.LogWarning("Decision {TxId} rejected: {Error}.", expectedTxId, pq);
                return false;
            }
            return true;
        }
    }
}