using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Deltanium.Blocker.Core;
using Deltanium.Blocker.Services;
using Deltanium.Blocker.Services.Ledger;
using Deltanium.Blocker.Services.Social;
using Deltanium.Blocker.Services.Utils;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using NBitcoin;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit;
using Block = Deltanium.Blocker.Core.Block;
using Transaction = Deltanium.Blocker.Core.Transaction;

namespace deltanium_blocker.Tests.Services;

/// <summary>
/// Hybrid signatures: once a key binds its ML-DSA-87 key (profile dsa), its requests from 10 minutes after the binding
/// need the ML-DSA signature too, at every place a signed request changes the chain (ledger rows, social txs, value txs).
/// </summary>
public class PqBindingTests
{
    private readonly Key _alice = new(), _bob = new();
    private readonly (string Dsa, MLDsaPrivateKeyParameters Sk) _aliceDsa = PqSignatureTests.NewKey();
    private readonly (string Dsa, MLDsaPrivateKeyParameters Sk) _otherDsa = PqSignatureTests.NewKey();
    private string Alice => _alice.PubKey.ToHex();
    private const long T0 = 1_800_000_000;

    private static string Sign(Key key, string message) =>
        Convert.ToBase64String(key.Sign(new uint256(SHA256.HashData(Encoding.UTF8.GetBytes(NetworkScope.Scope(message))))).ToDER());

    /// <summary>A social tx as Central forwards it, ECDSA-signed and, when <paramref name="pq"/> is given, ML-DSA-signed too.</summary>
    private static Transaction Social(Key k, TransactionType type, object body, string id, long ts, MLDsaPrivateKeyParameters? pq)
    {
        var json = JsonSerializer.Serialize(body);
        var message = BalanceCheckService.SignedMessage("POST", SocialTx.SubmitPath, ts.ToString(), json);
        var auth = new Dictionary<string, string> { ["method"] = "POST", ["path"] = SocialTx.SubmitPath, ["timestamp"] = ts.ToString(), ["body"] = json };
        if (pq != null) auth["pqSignature"] = PqSignatureTests.Sign(pq, message);
        return new Transaction
        {
            Id = id, Type = type, From = k.PubKey.ToHex(), Timestamp = ts,
            Data = JsonSerializer.Deserialize<Dictionary<string, object>>(JsonSerializer.Serialize(new { auth }))!,
            SignPayload = message, Signature = Sign(k, message)
        };
    }

    private Transaction Profile(object profile, long ts, MLDsaPrivateKeyParameters? pq)
    {
        var id = Guid.NewGuid().ToString("N");
        return Social(_alice, TransactionType.ProfileUpdate, new { id, type = "ProfileUpdate", from = Alice, fee = 1, data = new { profile } }, id, ts, pq);
    }

    private Transaction Follow(long ts, MLDsaPrivateKeyParameters? pq)
    {
        var id = Guid.NewGuid().ToString("N");
        return Social(_alice, TransactionType.Follow, new { id, type = "Follow", from = Alice, to = _bob.PubKey.ToHex(), fee = 1 }, id, ts, pq);
    }

    private static JsonElement Data(Transaction t) => JsonSerializer.SerializeToElement(t.Data);

    private (TransactionValidationService V, SocialIndex Index) Validator()
    {
        var index = new SocialIndex();
        var v = new TransactionValidationService(NullLogger<TransactionValidationService>.Instance, new Key().PubKey.ToHex())
        {
            DsaBindingFor = pk => index.Binding(pk), PqMode = "enforce", PqRequiredSince = null   // opt-in rule; strict below
        };
        return (v, index);
    }

    private bool Valid(TransactionValidationService v, Transaction t, out string error) =>
        v.ValidateSocial(t.Id, t.Type, t.From, Data(t), t.SignPayload!, t.Signature, out error);

    [Fact]
    public void Binding_an_ML_DSA_key_needs_a_signature_by_that_key()
    {
        SocialTx.TryRead(Profile(new { name = "A", dsa = _aliceDsa.Dsa }, T0, _aliceDsa.Sk), out var c, out var e).Should().BeTrue(e);
        c!.Profile!.Dsa.Should().Be(_aliceDsa.Dsa);
        SocialTx.TryRead(Profile(new { name = "A", dsa = _aliceDsa.Dsa }, T0, null), out _, out e).Should().BeFalse();
        e.Should().Contain("ML-DSA signature by that key");
        // Someone else's ML-DSA key cannot be bound with your own ML-DSA signature.
        SocialTx.TryRead(Profile(new { name = "A", dsa = _otherDsa.Dsa }, T0, _aliceDsa.Sk), out _, out e).Should().BeFalse();
        SocialTx.TryRead(Profile(new { name = "A", dsa = Convert.ToBase64String(new byte[64]) }, T0, _aliceDsa.Sk), out _, out e).Should().BeFalse();
        e.Should().Contain("2592");
    }

    [Fact]
    public void The_index_keeps_the_first_binding_and_its_signed_time()
    {
        var index = new SocialIndex();
        index.Binding(Alice).Should().BeNull();
        index.Apply(new Block { Height = 1, Transactions = { Profile(new { name = "A", dsa = _aliceDsa.Dsa }, T0, _aliceDsa.Sk) } });
        index.Apply(new Block { Height = 2, Transactions = { Profile(new { name = "Alice" }, T0 + 50, _aliceDsa.Sk) } });
        index.Apply(new Block { Height = 3, Transactions = { Profile(new { name = "Alice", dsa = _otherDsa.Dsa }, T0 + 60, _otherDsa.Sk) } });
        index.Binding(Alice).Should().Be(new DsaBinding(_aliceDsa.Dsa, T0));
        index.Binding(_alice.PubKey.Decompress().ToHex()).Should().Be(new DsaBinding(_aliceDsa.Dsa, T0));   // either encoding
        index.Profile(Alice)!.Profile.Name.Should().Be("Alice");
    }

    [Fact]
    public void After_the_grace_a_bound_keys_social_txs_need_its_ML_DSA_signature()
    {
        var (v, index) = Validator();
        Valid(v, Follow(T0, null), out var e).Should().BeTrue(e);                      // nothing bound yet
        index.Apply(new Block { Height = 1, Transactions = { Profile(new { dsa = _aliceDsa.Dsa }, T0, _aliceDsa.Sk) } });

        Valid(v, Follow(T0 + PqBinding.GraceSeconds - 1, null), out e).Should().BeTrue(e);   // still in the grace
        Valid(v, Follow(T0 + PqBinding.GraceSeconds, null), out e).Should().BeFalse();
        e.Should().Contain("need the ML-DSA signature");
        Valid(v, Follow(T0 + 3600, _otherDsa.Sk), out e).Should().BeFalse();
        e.Should().Contain("not the bound key's");
        Valid(v, Follow(T0 + 3600, _aliceDsa.Sk), out e).Should().BeTrue(e);

        // The bound key cannot be replaced, even with a valid proof for the new one.
        Valid(v, Profile(new { dsa = _otherDsa.Dsa }, T0 + 30, _otherDsa.Sk), out e).Should().BeFalse();
        e.Should().Contain("cannot be replaced");
        Valid(v, Profile(new { name = "A", dsa = _aliceDsa.Dsa }, T0 + 3600, _aliceDsa.Sk), out e).Should().BeTrue(e);

        v.PqMode = "warn";
        Valid(v, Follow(T0 + 3600, null), out e).Should().BeTrue(e);
    }

    [Fact]
    public void Ledger_rows_of_a_bound_key_need_its_ML_DSA_signature()
    {
        var binding = new DsaBinding(_aliceDsa.Dsa, T0);
        Func<string, DsaBinding?> lookup = pk => string.Equals(pk, Alice, StringComparison.OrdinalIgnoreCase) ? binding : null;
        ChainLedger.Row Row(long ts, MLDsaPrivateKeyParameters? pq)
        {
            var json = JsonSerializer.Serialize(new { toPublicKey = _bob.PubKey.ToHex(), amount = 2m });
            var message = BalanceCheckService.SignedMessage("POST", "/api/wallet/transfer", ts.ToString(), json);
            var auth = new RowAuth("POST", "/api/wallet/transfer", ts.ToString(), json, Sign(_alice, message),
                pq == null ? null : PqSignatureTests.Sign(pq, message));
            return new ChainLedger.Row("r" + ts, Alice, _bob.PubKey.ToHex(), "2.0000000000", "transfer", "t" + ts, "2027-01-15T08:00:00.000000Z", auth);
        }
        var since = new DateTime(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc);
        LedgerRowAuth.Check(new[] { Row(T0 + 3600, null) }, since).Should().BeNull();                         // rule not applied
        LedgerRowAuth.Check(new[] { Row(T0 + 60, null) }, since, null, lookup).Should().BeNull();              // grace
        LedgerRowAuth.Check(new[] { Row(T0 + 3600, null) }, since, null, lookup).Should().Contain("ML-DSA");
        LedgerRowAuth.Check(new[] { Row(T0 + 3600, _otherDsa.Sk) }, since, null, lookup).Should().Contain("not the bound key's");
        LedgerRowAuth.Check(new[] { Row(T0 + 3600, _aliceDsa.Sk) }, since, null, lookup).Should().BeNull();

        // The PQ signature travels in the row's auth JSON as Central writes it.
        var json = JsonSerializer.Serialize(Row(T0 + 3600, _aliceDsa.Sk).Auth);
        json.Should().Contain("\"pqSignature\"");
        JsonSerializer.Deserialize<RowAuth>(json)!.PqSignature.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public void Value_txs_of_a_bound_key_need_its_ML_DSA_signature()
    {
        var (v, index) = Validator();
        index.Apply(new Block { Height = 1, Transactions = { Profile(new { dsa = _aliceDsa.Dsa }, T0, _aliceDsa.Sk) } });
        JsonElement Value(long ts, MLDsaPrivateKeyParameters? pq)
        {
            var json = JsonSerializer.Serialize(new { toPublicKey = _bob.PubKey.ToHex(), amount = 1m });
            var message = BalanceCheckService.SignedMessage("POST", "/api/tip", ts.ToString(), json);
            var auth = new Dictionary<string, string> { ["method"] = "POST", ["path"] = "/api/tip", ["timestamp"] = ts.ToString(), ["body"] = json };
            if (pq != null) auth["pqSignature"] = PqSignatureTests.Sign(pq, message);
            return JsonSerializer.SerializeToElement(new { amount = "1", ledgerAtMs = 1, auth });
        }
        v.ValidateValuePq("x", Alice, Value(T0 + 3600, null), out var e).Should().BeFalse();
        v.ValidateValuePq("x", Alice, Value(T0 + 3600, _aliceDsa.Sk), out e).Should().BeTrue(e);
        v.ValidateValuePq("x", _bob.PubKey.ToHex(), Value(T0 + 3600, null), out e).Should().BeTrue(e);   // Bob bound nothing
    }

    // ---- Required since PQ_REQUIRED_SINCE: no ML-DSA key bound, nothing moves ----

    private static readonly DateTime Since = DateTimeOffset.FromUnixTimeSeconds(T0 - 86400).UtcDateTime;

    [Fact]
    public void Once_required_an_unbound_key_can_only_bind()
    {
        var (v, index) = Validator();
        v.PqRequiredSince = Since;
        Valid(v, Follow(T0 - 86400 - 1, null), out var e).Should().BeTrue(e);          // signed before the rule
        Valid(v, Follow(T0 - 10, null), out e).Should().BeFalse();
        e.Should().Contain("has not bound an ML-DSA key");
        Valid(v, Follow(T0 - 10, _aliceDsa.Sk), out e).Should().BeFalse();             // an ML-DSA signature alone binds nothing
        Valid(v, Profile(new { name = "A" }, T0 - 10, null), out e).Should().BeFalse(); // a profile without dsa is not a binding

        // The binding itself, signed by the key it binds.
        var bind = Profile(new { name = "A", dsa = _aliceDsa.Dsa }, T0, _aliceDsa.Sk);
        Valid(v, bind, out e).Should().BeTrue(e);
        index.Apply(new Block { Height = 1, Transactions = { bind } });

        // No grace: from the binding's own second, the bound key must sign.
        Valid(v, Follow(T0, null), out e).Should().BeFalse();
        e.Should().Contain("need the ML-DSA signature");
        Valid(v, Follow(T0 + 1, _otherDsa.Sk), out e).Should().BeFalse();
        Valid(v, Follow(T0 + 1, _aliceDsa.Sk), out e).Should().BeTrue(e);
        // A request signed before the binding stays refused at any height (deterministic).
        Valid(v, Follow(T0 - 5, _aliceDsa.Sk), out e).Should().BeFalse();
        // Re-binding the same key later is an ordinary bound request; another key is refused.
        Valid(v, Profile(new { name = "B", dsa = _aliceDsa.Dsa }, T0 + 2, _aliceDsa.Sk), out e).Should().BeTrue(e);
        Valid(v, Profile(new { dsa = _otherDsa.Dsa }, T0 + 3, _otherDsa.Sk), out e).Should().BeFalse();
    }

    [Fact]
    public void Once_required_an_unbound_key_cannot_move_D_on_chain()
    {
        DsaBinding? binding = null;
        Func<string, DsaBinding?> lookup = pk => string.Equals(pk, Alice, StringComparison.OrdinalIgnoreCase) ? binding : null;
        ChainLedger.Row Row(string path, object body, string kind, long ts, MLDsaPrivateKeyParameters? pq)
        {
            var json = JsonSerializer.Serialize(body);
            var message = BalanceCheckService.SignedMessage("POST", path, ts.ToString(), json);
            var auth = new RowAuth("POST", path, ts.ToString(), json, Sign(_alice, message), pq == null ? null : PqSignatureTests.Sign(pq, message));
            return new ChainLedger.Row("r" + ts + kind, Alice, kind == "transfer" ? _bob.PubKey.ToHex() : "ops", "1.0000000000", kind, "t" + ts,
                "2027-01-15T08:00:00.000000Z", auth);
        }
        ChainLedger.Row Transfer(long ts, MLDsaPrivateKeyParameters? pq) =>
            Row("/api/wallet/transfer", new { toPublicKey = _bob.PubKey.ToHex(), amount = 1m }, "transfer", ts, pq);
        var since = new DateTime(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc);

        LedgerRowAuth.Check(new[] { Transfer(T0 - 86400 - 1, null) }, since, null, lookup, Since).Should().BeNull();
        LedgerRowAuth.Check(new[] { Transfer(T0, null) }, since, null, lookup, Since).Should().Contain("has not bound");
        LedgerRowAuth.Check(new[] { Transfer(T0, _aliceDsa.Sk) }, since, null, lookup, Since).Should().Contain("has not bound");

        // The fee row of the binding ProfileUpdate itself carries the binding request: allowed.
        var id = Guid.NewGuid().ToString("N");
        var bindBody = new { id, type = "ProfileUpdate", from = Alice, fee = 1, data = new { profile = new { dsa = _aliceDsa.Dsa } } };
        PqBinding.DsaInRequest(SocialTx.SubmitPath, JsonSerializer.Serialize(bindBody)).Should().Be(_aliceDsa.Dsa);
        PqBinding.DsaInRequest("/api/wallet/transfer", JsonSerializer.Serialize(bindBody)).Should().BeNull();
        var fee = Row(SocialTx.SubmitPath, bindBody, "fee:tx", T0, _aliceDsa.Sk);
        LedgerRowAuth.Check(new[] { fee }, since, null, lookup, Since).Should().NotContain("ML-DSA");   // the PQ rule passes it
        LedgerRowAuth.Check(new[] { Row(SocialTx.SubmitPath, bindBody, "fee:tx", T0, _otherDsa.Sk) }, since, null, lookup, Since)
            .Should().Contain("has not bound");                                                                    // wrong proof

        binding = new DsaBinding(_aliceDsa.Dsa, T0);
        LedgerRowAuth.Check(new[] { Transfer(T0 + 1, null) }, since, null, lookup, Since).Should().Contain("ML-DSA");
        LedgerRowAuth.Check(new[] { Transfer(T0 + 1, _aliceDsa.Sk) }, since, null, lookup, Since).Should().BeNull();
    }

    [Fact]
    public void Once_required_value_txs_of_an_unbound_key_are_refused()
    {
        var (v, _) = Validator();
        v.PqRequiredSince = Since;
        var json = JsonSerializer.Serialize(new { toPublicKey = Alice, amount = 1m });
        var message = BalanceCheckService.SignedMessage("POST", "/api/tip", T0.ToString(), json);
        var data = JsonSerializer.SerializeToElement(new { amount = "1", ledgerAtMs = 1,
            auth = new Dictionary<string, string> { ["method"] = "POST", ["path"] = "/api/tip", ["timestamp"] = T0.ToString(), ["body"] = json } });
        v.ValidateValuePq("x", _bob.PubKey.ToHex(), data, out var e).Should().BeFalse();
        e.Should().Contain("has not bound");
        v.PqMode = "off";
        v.ValidateValuePq("x", _bob.PubKey.ToHex(), data, out e).Should().BeTrue(e);
    }
}