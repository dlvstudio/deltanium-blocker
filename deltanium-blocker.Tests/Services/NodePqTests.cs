using System.Security.Cryptography;
using System.Text;
using Deltanium.Blocker.Core;
using Deltanium.Blocker.Services;
using FluentAssertions;
using NBitcoin;
using Xunit;

namespace deltanium_blocker.Tests.Services;

/// <summary>Node keys (Blockers, Stores) bind their SystemPq ML-DSA key on chain like users; from the system date their
/// DLTP proofs and version attestations need the ML-DSA half once bound.</summary>
[Collection(SystemPqStatic.Name)]
public sealed class NodePqTests : IDisposable
{
    private const long T0 = 1_800_000_000;
    private readonly Key _node = new(), _other = new();

    public NodePqTests() => SystemPq.RequiredSince = DateTimeOffset.FromUnixTimeSeconds(T0).UtcDateTime;
    public void Dispose() => SystemPq.RequiredSince = null;

    [Fact]
    public void A_node_signs_requests_as_a_user_and_proofs_as_a_system_key_with_one_ML_DSA_key()
    {
        var dsa = NodePq.Dsa(_node);
        PqSignature.Verify(dsa, "POST/api/tx/pull1", SystemPq.SignRequest(NodePq.PrivateHex(_node), "POST/api/tx/pull1")).Should().BeTrue();
        SystemPq.Verify(dsa, "POST/api/tx/pull1", SystemPq.SignRequest(NodePq.PrivateHex(_node), "POST/api/tx/pull1")).Should().BeFalse();

        var proof = SystemPq.Sign(NodePq.PrivateHex(_node), "DLTP-ID|abc");
        var bound = new DsaBinding(dsa, T0 - 100);
        NodePq.ProofError(bound, "DLTP-ID|abc", proof, T0 + 1).Should().BeNull();
        NodePq.ProofError(bound, "DLTP-ID|abd", proof, T0 + 1).Should().NotBeNull();
        NodePq.ProofError(bound, "DLTP-ID|abc", null, T0 + 1).Should().NotBeNull();
        NodePq.ProofError(bound, "DLTP-ID|abc", null, T0 - 1).Should().BeNull();      // before the date
        NodePq.ProofError(null, "DLTP-ID|abc", null, T0 + 1).Should().BeNull();       // node not bound yet
    }

    [Fact]
    public void Version_attestations_carry_an_ML_DSA_half()
    {
        var a = VersionAttestation.Create("tx1", VersionAttestation.Store, "1.0", "abc", NodePq.PrivateHex(_node));
        a.IsValidFor("tx1").Should().BeTrue();
        a.PqError("tx1", NodePq.Dsa(_node), T0 + 1).Should().BeNull();
        a.PqError("tx1", NodePq.Dsa(_other), T0 + 1).Should().Contain("ML-DSA");
        (a with { PqSignature = null }).PqError("tx1", NodePq.Dsa(_node), T0 + 1).Should().Contain("ML-DSA");
        (a with { PqSignature = null }).PqError("tx1", null, T0 + 1).Should().BeNull();
    }

    [Fact]
    public void The_binding_work_has_16_leading_zero_bits_over_Centrals_prefix()
    {
        var pk = _node.PubKey.ToHex();
        var dsa = NodePq.Dsa(_node);
        var nonce = NodePq.BindWork(pk, dsa);
        var prefix = NetworkScope.Scope("deltanium/pq-bind v1\n" + pk + "\n" +
            Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(dsa))).ToLowerInvariant()) + "\n";
        var h = SHA256.HashData(Encoding.UTF8.GetBytes(prefix + nonce));
        (h[0] == 0 && h[1] == 0).Should().BeTrue();
    }

    [Fact]
    public void The_node_key_derivation_is_the_Stores()
    {
        // Same vector as the Store's NodePqTests.
        SystemPq.Hash(SystemPq.PublicKey(new string('0', 0) + string.Concat(Enumerable.Repeat("01", 32))))
            .Should().Be("b94c6566b58428d1baf05621289e58d6725fdd30d3bf06ca8d51a8b41b3fcbf5");
    }

    [Fact]
    public void A_bound_Store_must_sign_contracts_made_after_its_binding_with_ML_DSA()
    {
        var dsa = NodePq.Dsa(_node);
        var v = new Deltanium.Blocker.Services.Utils.TransactionValidationService(
            Microsoft.Extensions.Logging.Abstractions.NullLogger<Deltanium.Blocker.Services.Utils.TransactionValidationService>.Instance, _other.PubKey.ToHex())
        { DsaBindingFor = pk => pk == _node.PubKey.ToHex() ? new DsaBinding(dsa, T0 + 10) : null };
        System.Text.Json.JsonElement J(object o) => System.Text.Json.JsonSerializer.SerializeToElement(o);
        const string hash = "abcd";
        var good = SystemPq.Sign(NodePq.PrivateHex(_node), hash);
        v.StorePqError(_node.PubKey.ToHex(), hash, J(new { storageNodePqSignature = good }), J(new { createdAtUnix = T0 + 20 }), T0 + 30).Should().BeNull();
        v.StorePqError(_node.PubKey.ToHex(), hash, J(new { }), J(new { createdAtUnix = T0 + 20 }), T0 + 30).Should().Contain("missing");
        v.StorePqError(_node.PubKey.ToHex(), "abce", J(new { storageNodePqSignature = good }), J(new { createdAtUnix = T0 + 20 }), T0 + 30).Should().Contain("not valid");
        // Made before the Store bound its key: still fine without (resubmits of older contracts).
        v.StorePqError(_node.PubKey.ToHex(), hash, J(new { }), J(new { createdAtUnix = T0 + 5 }), T0 + 30).Should().BeNull();
        // A Store that has not bound: nothing to check.
        v.StorePqError(_other.PubKey.ToHex(), hash, J(new { }), J(new { createdAtUnix = T0 + 20 }), T0 + 30).Should().BeNull();
    }
}
