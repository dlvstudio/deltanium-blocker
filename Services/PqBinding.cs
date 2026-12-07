using System;
using System.Globalization;
using System.Linq;
using System.Text.Json;

namespace Deltanium.Blocker.Services
{
    /// <summary>An ML-DSA-87 key bound to a secp256k1 key in its on-chain profile, and the signed time it was bound.
    /// [RetiredAt] (when not 0): the signed time of the key's KeyRotation to [Successor]; it signs nothing after that.</summary>
    public sealed record DsaBinding(string Dsa, long BoundAt, long RetiredAt = 0, string? Successor = null);

    /// <summary>
    /// When a key's requests need the ML-DSA signature too.
    ///
    /// <b>Required (from <see cref="DefaultRequiredSince"/>, PQ_REQUIRED_SINCE):</b> every request a key signs at or after
    /// that time must come from a key that had already bound its ML-DSA key (profile <c>dsa</c>) when it signed, and carry
    /// a valid ML-DSA-87 signature by that key (<c>X-PQ-Signature</c> at Central, <c>auth.pqSignature</c> on chain). The
    /// one exception is the binding request itself, signed by the key it binds. A key that never bound one can receive D
    /// but cannot move it, so there is no account that only ECDSA protects.
    ///
    /// <b>Before that time (opt-in):</b> a bound key's requests signed <see cref="GraceSeconds"/> or more after the binding
    /// need the ML-DSA signature; unbound keys sign with ECDSA alone.
    ///
    /// The rule depends only on the request's own signed timestamp and the chain, so every Blocker decides the same at
    /// any height. Central applies the same rule before booking.
    /// </summary>
    public static class PqBinding
    {
        public const long GraceSeconds = 600;

        /// <summary>PQ_SIGNATURE_CHECK: enforce (default), warn, or off.</summary>
        public static string Mode => (Environment.GetEnvironmentVariable("PQ_SIGNATURE_CHECK") ?? "enforce").Trim().ToLowerInvariant();

        /// <summary>
        /// When binding becomes required on each network. It must lie after every Blocker of that network runs this rule,
        /// because blocks already on chain are revalidated when a node syncs. A non-empty NETWORK_ID is a test network.
        /// </summary>
        public static string DefaultRequiredSince =>
            Core.NetworkScope.Id.Length > 0 ? "2026-12-04T06:00:00Z" : "2026-12-08T12:00:00Z";

        public static DateTime? RequiredSince { get; set; } =
            DateTime.TryParse(Environment.GetEnvironmentVariable("PQ_REQUIRED_SINCE") ?? DefaultRequiredSince, CultureInfo.InvariantCulture,
                DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var since) ? since : null;

        /// <summary>
        /// Null when the request is fine, else why not. <paramref name="message"/> is the unscoped signed text;
        /// <paramref name="selfDsa"/> is the ML-DSA key the request itself binds (a ProfileUpdate naming dsa), if any.
        /// </summary>
        public static string? Check(DsaBinding? binding, string message, string timestamp, string? pqSignature,
            string? selfDsa = null, DateTime? requiredSince = null)
        {
            if (!long.TryParse(timestamp, NumberStyles.Integer, CultureInfo.InvariantCulture, out var ts)) return "the signed timestamp is not a number";
            if (Retired(binding, ts) is { } retired) return retired;
            var required = requiredSince is { } since && ts >= new DateTimeOffset(DateTime.SpecifyKind(since, DateTimeKind.Utc)).ToUnixTimeSeconds();
            if (!required)
            {
                if (binding == null || ts < binding.BoundAt + GraceSeconds) return null;
                return Verified(binding.Dsa, message, pqSignature);
            }
            if (binding != null && binding.BoundAt <= ts) return Verified(binding.Dsa, message, pqSignature);
            // The binding request itself: signed by the key it binds (its proof of possession).
            if (selfDsa != null && (binding == null || binding.Dsa == selfDsa) && PqSignature.Verify(selfDsa, message, pqSignature)) return null;
            return "this key has not bound an ML-DSA key yet (profile dsa): bind one first, then sign with it";
        }

        /// <summary>Why a request signed at [ts] is refused because the key rotated away before it, or null.</summary>
        public static string? Retired(DsaBinding? binding, long ts) =>
            binding is { RetiredAt: > 0 } b && ts > b.RetiredAt
                ? $"this key moved to a new key ({Short(b.Successor)}) by a KeyRotation and can no longer sign" : null;

        private static string Short(string? k) => string.IsNullOrEmpty(k) ? "?" : k.Length > 12 ? k[..12] + "…" : k;

        private static string? Verified(string dsa, string message, string? pqSignature)
        {
            if (string.IsNullOrEmpty(pqSignature)) return "this key has bound an ML-DSA key: its requests need the ML-DSA signature too";
            return PqSignature.Verify(dsa, message, pqSignature) ? null : "the ML-DSA signature is not the bound key's over this request";
        }

        /// <summary>The ML-DSA key a carried POST /api/tx/submit ProfileUpdate binds (data.profile.dsa), or null.</summary>
        public static string? DsaInRequest(string path, string body)
        {
            if (!string.Equals(path.Split('?')[0], Social.SocialTx.SubmitPath, StringComparison.Ordinal)) return null;
            try
            {
                using var doc = JsonDocument.Parse(body);
                JsonElement? Obj(JsonElement o, string n) => o.ValueKind == JsonValueKind.Object
                    ? o.EnumerateObject().Where(p => string.Equals(p.Name, n, StringComparison.OrdinalIgnoreCase) && p.Value.ValueKind == JsonValueKind.Object)
                        .Select(p => (JsonElement?)p.Value).FirstOrDefault() : null;
                var p = Obj(doc.RootElement, "data") is { } d ? Obj(d, "profile") : null;
                if (p == null) return null;
                foreach (var x in p.Value.EnumerateObject())
                    if (string.Equals(x.Name, "dsa", StringComparison.OrdinalIgnoreCase) && x.Value.ValueKind == JsonValueKind.String &&
                        x.Value.GetString() is { } s && s.Trim().Length > 0)
                        return s.Trim();
            }
            catch (JsonException) { }
            return null;
        }
    }
}
