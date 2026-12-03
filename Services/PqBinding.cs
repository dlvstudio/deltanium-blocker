using System;
using System.Globalization;

namespace Deltanium.Blocker.Services
{
    /// <summary>An ML-DSA-87 key bound to a secp256k1 key in its on-chain profile, and the signed time it was bound.</summary>
    public sealed record DsaBinding(string Dsa, long BoundAt);

    /// <summary>
    /// When a key's requests need the ML-DSA signature too.
    ///
    /// Once a key has bound its ML-DSA key (profile <c>dsa</c>), every request it signs with a timestamp at least
    /// <see cref="GraceSeconds"/> after the binding must carry a valid ML-DSA-87 signature by the bound key
    /// (<c>X-PQ-Signature</c> at Central, <c>auth.pqSignature</c> on chain). The rule depends only on the request's own
    /// signed timestamp and the chain, so every Blocker decides the same at any height, and the grace covers requests
    /// signed while the binding was still on its way into a block. Central applies the same rule before booking.
    /// </summary>
    public static class PqBinding
    {
        public const long GraceSeconds = 600;

        /// <summary>PQ_SIGNATURE_CHECK: enforce (default), warn, or off.</summary>
        public static string Mode => (Environment.GetEnvironmentVariable("PQ_SIGNATURE_CHECK") ?? "enforce").Trim().ToLowerInvariant();

        /// <summary>Null when the request is fine, else why not. <paramref name="message"/> is the unscoped signed text.</summary>
        public static string? Check(DsaBinding? binding, string message, string timestamp, string? pqSignature)
        {
            if (binding == null) return null;
            if (!long.TryParse(timestamp, NumberStyles.Integer, CultureInfo.InvariantCulture, out var ts)) return "the signed timestamp is not a number";
            if (ts < binding.BoundAt + GraceSeconds) return null;
            if (string.IsNullOrEmpty(pqSignature)) return "this key has bound an ML-DSA key: its requests need the ML-DSA signature too";
            return PqSignature.Verify(binding.Dsa, message, pqSignature) ? null : "the ML-DSA signature is not the bound key's over this request";
        }
    }
}
