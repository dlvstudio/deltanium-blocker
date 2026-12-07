using System;
using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Deltanium.Blocker.Core;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Deltanium.Blocker.Services
{
    /// <summary>
    /// The quantum-safe half of system signatures (Central, Super Admin, Block Creators): ML-DSA-87 next to the
    /// secp256k1 ECDSA signature over the same text.
    ///
    /// A system key's ML-DSA key comes from its secp256k1 private key, so there is nothing new to keep:
    /// <c>ξ = HKDF-SHA256(ikm = private key (32 bytes), salt "deltanium/pq-system", info "ML-DSA-87 keygen v1", 32)</c>.
    /// Signatures are pure ML-DSA-87 (hedged) with the FIPS 204 context <see cref="Context"/> over the UTF-8 of the
    /// network-scoped message, the same text the ECDSA signature covers.
    ///
    /// Central's and Super Admin's ML-DSA public keys are pinned here per network (env overrides), as their ECDSA keys are
    /// pinned in config. A Block Creator's key travels in its blocks; Central's ML-DSA slot signature names its hash.
    /// From <see cref="RequiredSince"/> every system signature needs its ML-DSA half; older artifacts are history.
    /// </summary>
    public static class SystemPq
    {
        public static readonly byte[] Context = Encoding.ASCII.GetBytes("deltanium/system v1");
        private static readonly byte[] Salt = Encoding.ASCII.GetBytes("deltanium/pq-system");
        private static readonly byte[] Info = Encoding.ASCII.GetBytes("ML-DSA-87 keygen v1");
        private static readonly ConcurrentDictionary<string, MLDsaPrivateKeyParameters> Keys = new();

        private static bool Testnet => !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("NETWORK_ID"));

        /// <summary>When system signatures need their ML-DSA half: after every Central, Blocker and Store runs this code.
        /// Blocks and txs from before it are history (re-validated on sync without it).</summary>
        public static string DefaultRequiredSince => Testnet ? "2026-12-04T16:00:00Z" : "2026-12-08T12:00:00Z";

        public static DateTime? RequiredSince { get; set; } =
            DateTime.TryParse(Environment.GetEnvironmentVariable("PQ_SYSTEM_REQUIRED_SINCE") ?? DefaultRequiredSince, CultureInfo.InvariantCulture,
                DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var t) ? t : null;

        /// <summary>Central's ML-DSA-87 public key (base64). Env CENTRAL_DSA_PUBLIC_KEY overrides the pinned one.</summary>
        public static string? CentralDsa { get; set; } = Pinned("CENTRAL_DSA_PUBLIC_KEY", SystemKeys.CentralDsa(Testnet));

        /// <summary>Super Admin's ML-DSA-87 public key (base64). Env SUPER_ADMIN_DSA_PUBLIC_KEY overrides the pinned one.</summary>
        public static string? SuperAdminDsa { get; set; } = Pinned("SUPER_ADMIN_DSA_PUBLIC_KEY", SystemKeys.SuperAdminDsa(Testnet));

        private static string? Pinned(string env, string? fallback)
        {
            var v = Environment.GetEnvironmentVariable(env);
            v = string.IsNullOrWhiteSpace(v) ? fallback : v.Trim();
            return string.IsNullOrWhiteSpace(v) ? null : v;
        }

        /// <summary>Does an artifact signed at <paramref name="unixSeconds"/> need the ML-DSA half?</summary>
        public static bool Required(long unixSeconds) =>
            PqBinding.Mode == "enforce" && RequiredSince is { } since && unixSeconds >= new DateTimeOffset(since, TimeSpan.Zero).ToUnixTimeSeconds();

        /// <summary>Null when <paramref name="pqSignature"/> is <paramref name="dsa"/>'s signature over the message, or when
        /// it is not needed yet; else why not.</summary>
        public static string? Check(string what, string? dsa, string message, string? pqSignature, long unixSeconds)
        {
            if (!Required(unixSeconds)) return null;
            if (string.IsNullOrWhiteSpace(dsa)) return $"no ML-DSA key is pinned for {what}";
            if (string.IsNullOrWhiteSpace(pqSignature)) return $"{what}'s ML-DSA signature is missing";
            return Verify(dsa, message, pqSignature) ? null : $"{what}'s ML-DSA signature is not valid";
        }

        /// <summary>
        /// Null when the block carries valid ML-DSA signatures by Central (its slot) and by its creator, or does not need
        /// them yet. Once a block in the chain needed them, every later one does (<paramref name="tipTimestamp"/>), so an
        /// earlier timestamp on a new block cannot skip the rule.
        /// </summary>
        public static string? CheckBlock(Block b, long tipTimestamp = 0)
        {
            if (b.Height == 0 || !Required(Math.Max(b.Timestamp, tipTimestamp))) return null;
            if (string.IsNullOrEmpty(b.CreatorDsa) || PqSignature.CheckPublicKey(b.CreatorDsa) is { } bad)
                return "the block does not carry its creator's ML-DSA key";
            if (!Verify(b.CreatorDsa, b.Id, b.CreatorPqSignature)) return "the creator's ML-DSA signature on the block is missing or not valid";
            if (string.IsNullOrWhiteSpace(CentralDsa)) return "no ML-DSA key is pinned for Central";
            return Verify(CentralDsa, Block.SlotPqMessage(b), b.CentralAuthorizationPqSignature)
                ? null : "Central's ML-DSA signature on the block slot is missing or not valid";
        }

        public static bool Verify(string? dsa, string message, string? pqSignature) =>
            PqSignature.VerifyRaw(dsa, Encoding.UTF8.GetBytes(NetworkScope.Scope(message)), pqSignature, Context);

        /// <summary>sha256hex of the base64 text of an ML-DSA public key (what Central's slot signature names).</summary>
        public static string Hash(string? dsa) =>
            Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes((dsa ?? "").Trim()))).ToLowerInvariant();

        public static byte[] Seed(byte[] secp256k1Private) =>
            HKDF.DeriveKey(HashAlgorithmName.SHA256, secp256k1Private, 32, Salt, Info);

        private static MLDsaPrivateKeyParameters Key(string privateHex) =>
            Keys.GetOrAdd(privateHex.Trim().ToLowerInvariant(),
                h => MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_87, Seed(Convert.FromHexString(h))));

        /// <summary>The ML-DSA-87 public key (base64) of the system key with this secp256k1 private key (hex).</summary>
        public static string PublicKey(string privateHex) => Convert.ToBase64String(Key(privateHex).GetPublicKey().GetEncoded());

        /// <summary>The users' request context: a node signs its own requests to Central and the Stores with it, like a
        /// user, with the ML-DSA key it bound on chain (its profile dsa is <see cref="PublicKey"/>).</summary>
        public static readonly byte[] RequestContext = Encoding.ASCII.GetBytes("deltanium/request v1");

        /// <summary>ML-DSA-87 signature (base64) over the network-scoped message, as a user request (X-PQ-Signature).</summary>
        public static string SignRequest(string privateHex, string message) => SignWith(privateHex, message, RequestContext);

        /// <summary>ML-DSA-87 signature (base64) over the network-scoped message.</summary>
        public static string Sign(string privateHex, string message) => SignWith(privateHex, message, Context);

        private static string SignWith(string privateHex, string message, byte[] context)
        {
            var m = Encoding.UTF8.GetBytes(NetworkScope.Scope(message));
            var s = new MLDsaSigner(MLDsaParameters.ml_dsa_87, deterministic: false);
            s.Init(true, new ParametersWithContext(Key(privateHex), context));
            s.BlockUpdate(m, 0, m.Length);
            return Convert.ToBase64String(s.GenerateSignature());
        }
    }
}
