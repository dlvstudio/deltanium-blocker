using System.Text;
using System.Text.Json;
using Deltanium.Blocker.Core;
using Deltanium.Blocker.Services;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Xunit;

namespace deltanium_blocker.Tests.Services
{
    /// <summary>ML-DSA-87 (BouncyCastle) against NIST's own ACVP vectors, and the request signature built on it.</summary>
    public class PqSignatureTests
    {
        // Source: usnistgov/ACVP-Server gen-val/json-files ML-DSA-sigVer-FIPS204 and ML-DSA-sigGen-FIPS204 (internalProjection),
        // ML-DSA-87, external pure interface.
        private static readonly JsonElement Acvp = JsonDocument.Parse(File.ReadAllText(
            Path.Combine(AppContext.BaseDirectory, "Services", "mldsa87_acvp.json"))).RootElement;

        private static string B64(string hex) => Convert.ToBase64String(Convert.FromHexString(hex));

        private static IEnumerable<JsonElement> External(string set) =>
            Acvp.GetProperty(set).EnumerateArray().Where(t => t.GetProperty("interface").GetString() == "external");

        [Fact]
        public void SigVer_matches_NIST()
        {
            var cases = External("sigVer").ToList();
            Assert.True(cases.Count >= 15);
            Assert.Contains(cases, t => !t.GetProperty("testPassed").GetBoolean());
            foreach (var t in cases)
            {
                var ok = PqSignature.VerifyRaw(B64(t.GetProperty("pk").GetString()!), Convert.FromHexString(t.GetProperty("message").GetString()!),
                    B64(t.GetProperty("signature").GetString()!), Convert.FromHexString(t.GetProperty("context").GetString()!));
                Assert.True(ok == t.GetProperty("testPassed").GetBoolean(), $"tcId {t.GetProperty("tcId")}: {t.GetProperty("reason")}");
            }
        }

        [Fact]
        public void SigGen_signatures_from_NIST_verify()
        {
            var cases = External("sigGen").ToList();
            Assert.True(cases.Count >= 6);
            foreach (var t in cases)
                Assert.True(PqSignature.VerifyRaw(B64(t.GetProperty("pk").GetString()!), Convert.FromHexString(t.GetProperty("message").GetString()!),
                    B64(t.GetProperty("signature").GetString()!), Convert.FromHexString(t.GetProperty("context").GetString()!)), $"tcId {t.GetProperty("tcId")}");
        }

        internal static (string Dsa, MLDsaPrivateKeyParameters Sk) NewKey()
        {
            var g = new MLDsaKeyPairGenerator();
            g.Init(new MLDsaKeyGenerationParameters(new SecureRandom(), MLDsaParameters.ml_dsa_87));
            var kp = g.GenerateKeyPair();
            return (Convert.ToBase64String(((MLDsaPublicKeyParameters)kp.Public).GetEncoded()), (MLDsaPrivateKeyParameters)kp.Private);
        }

        /// <summary>What the App sends as X-PQ-Signature for <paramref name="message"/>.</summary>
        internal static string Sign(MLDsaPrivateKeyParameters sk, string message)
        {
            var m = Encoding.UTF8.GetBytes(NetworkScope.Scope(message));
            var s = new MLDsaSigner(MLDsaParameters.ml_dsa_87, deterministic: false);
            s.Init(true, new ParametersWithContext(sk, PqSignature.Context));
            s.BlockUpdate(m, 0, m.Length);
            return Convert.ToBase64String(s.GenerateSignature());
        }

        [Fact]
        public void Request_signature_is_bound_to_message_key_and_context()
        {
            var (dsa, sk) = NewKey();
            var (other, _) = NewKey();
            var msg = "POST/api/wallet/transfer1764750000abc";
            var sig = Sign(sk, msg);
            Assert.Equal(PqSignature.SignatureBytes, Convert.FromBase64String(sig).Length);
            Assert.True(PqSignature.Verify(dsa, msg, sig));
            Assert.False(PqSignature.Verify(dsa, msg + "x", sig));
            Assert.False(PqSignature.Verify(other, msg, sig));
            Assert.False(PqSignature.VerifyRaw(dsa, Encoding.UTF8.GetBytes(NetworkScope.Scope(msg)), sig, Array.Empty<byte>()));
            Assert.False(PqSignature.Verify(dsa, msg, null));
            Assert.False(PqSignature.Verify("not base64", msg, sig));
            Assert.Null(PqSignature.CheckPublicKey(dsa));
            Assert.NotNull(PqSignature.CheckPublicKey(Convert.ToBase64String(new byte[100])));
        }
    }
}
