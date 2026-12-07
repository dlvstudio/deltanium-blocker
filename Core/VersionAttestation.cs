using System;
using System.Security.Cryptography;
using System.Text;
using Deltanium.Blocker.Services;
using NBitcoin;

namespace Deltanium.Blocker.Core
{
    /// <summary>
    /// A component (api, store, blocker) states which build handled a transaction and signs that statement
    /// with its own key: sha256(NetworkScope.Scope(Message(...))), ECDSA DER, base64.
    /// The API's comes with Central's decision, a Store's with the tx it submits, the Blocker's when it accepts the tx.
    /// </summary>
    /// [PqSignature]: the ML-DSA-87 half (system context, the node's SystemPq key) over the same message. From
    /// PQ_SYSTEM_REQUIRED_SINCE it is needed from Central (pinned key) and from any node that bound its ML-DSA key.
    public record VersionAttestation(string Service, string Version, string Commit, string PublicKey, string Signature,
        string? PqSignature = null)
    {
        public const string Api = "api";
        public const string Store = "store";
        public const string Blocker = "blocker";

        public static string Message(string txId, string service, string version, string commit) =>
            $"DELTANIUM-TX-VERSION\n{txId}\n{service}\n{version}\n{commit}";

        public bool IsValidFor(string txId) =>
            !string.IsNullOrWhiteSpace(Service) && !string.IsNullOrWhiteSpace(Version) &&
            !string.IsNullOrWhiteSpace(PublicKey) && !string.IsNullOrWhiteSpace(Signature) &&
            SignatureVerifier.Verify(PublicKey, Message(txId, Service, Version, Commit ?? ""), Signature);

        /// <summary>Null when the ML-DSA half is fine or not needed (no key known for the signer, or before the date).</summary>
        public string? PqError(string txId, string? dsa, long unixSeconds)
        {
            if (string.IsNullOrWhiteSpace(dsa) || !SystemPq.Required(unixSeconds)) return null;
            return SystemPq.Verify(dsa, Message(txId, Service, Version, Commit ?? ""), PqSignature)
                ? null : $"the {Service} version attestation lacks a valid ML-DSA signature";
        }

        public static VersionAttestation Create(string txId, string service, string version, string commit, string privateKeyHex)
        {
            var key = new Key(Convert.FromHexString(privateKeyHex));
            var hash = SHA256.HashData(Encoding.UTF8.GetBytes(NetworkScope.Scope(Message(txId, service, version, commit))));
            var sig = Convert.ToBase64String(key.Sign(new uint256(hash)).ToDER());
            return new VersionAttestation(service, version, commit, key.PubKey.ToHex(), sig,
                SystemPq.Sign(privateKeyHex, Message(txId, service, version, commit)));
        }
    }
}
