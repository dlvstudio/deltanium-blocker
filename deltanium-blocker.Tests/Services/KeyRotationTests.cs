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
/// Q5 key rotation: an old key (O) moves its account to a successor (N) with a KeyRotation signed by O (ECDSA and
/// ML-DSA) and agreed to by N (ECDSA and ML-DSA over the rotation statement). O then signs nothing more; its profile,
/// followers and follows go to N, and later follows of O land on N.
/// </summary>
public class KeyRotationTests
{
    private const long T0 = 1_800_000_000;
    private readonly Key _old = new(), _new = new(), _fan = new(), _idol = new(), _thief = new();
    private readonly (string Dsa, MLDsaPrivateKeyParameters Sk) _oldDsa = PqSignatureTests.NewKey(), _newDsa = PqSignatureTests.NewKey(),
        _fanDsa = PqSignatureTests.NewKey(), _thiefDsa = PqSignatureTests.NewKey();
    private long _height;

    private static string Pk(Key k) => k.PubKey.ToHex();

    private static string Sign(Key key, string message) =>
        Convert.ToBase64String(key.Sign(new uint256(SHA256.HashData(Encoding.UTF8.GetBytes(NetworkScope.Scope(message))))).ToDER());

    private static Transaction Social(Key k, TransactionType type, object body, string id, long ts, MLDsaPrivateKeyParameters? pq)
    {
        var json = JsonSerializer.Serialize(body);
        var message = BalanceCheckService.SignedMessage("POST", SocialTx.SubmitPath, ts.ToString(), json);
        var auth = new Dictionary<string, string> { ["method"] = "POST", ["path"] = SocialTx.SubmitPath, ["timestamp"] = ts.ToString(), ["body"] = json };
        if (pq != null) auth["pqSignature"] = PqSignatureTests.Sign(pq, message);
        return new Transaction
        {
            Id = id, Type = type, From = Pk(k), Timestamp = ts,
            Data = JsonSerializer.Deserialize<Dictionary<string, object>>(JsonSerializer.Serialize(new { auth }))!,
            SignPayload = message, Signature = Sign(k, message)
        };
    }

    private static Transaction Bind(Key k, (string Dsa, MLDsaPrivateKeyParameters Sk) d, long ts, string? name = null)
    {
        var id = Guid.NewGuid().ToString("N");
        return Social(k, TransactionType.ProfileUpdate, new { id, type = "ProfileUpdate", from = Pk(k), fee = 0, data = new { profile = new { name, dsa = d.Dsa } } },
            id, ts, d.Sk);
    }

    private static Transaction Follow(Key k, MLDsaPrivateKeyParameters sk, Key target, long ts)
    {
        var id = Guid.NewGuid().ToString("N");
        return Social(k, TransactionType.Follow, new { id, type = "Follow", from = Pk(k), to = Pk(target), fee = 1 }, id, ts, sk);
    }

    /// <summary>[from] rotates to [to]; [to] agrees with [toKey]/[toDsa] (another key's to forge the consent).</summary>
    private static Transaction Rotation(Key from, MLDsaPrivateKeyParameters? fromSk, Key to, long ts, Key? toKey = null,
        MLDsaPrivateKeyParameters? toSk = null)
    {
        var id = Guid.NewGuid().ToString("N");
        var statement = SocialTx.RotationStatement(Pk(from), Pk(to));
        var data = new
        {
            successor = Pk(to),
            successorSignature = Sign(toKey ?? to, statement),
            successorPqSignature = PqSignatureTests.Sign(toSk!, statement)
        };
        return Social(from, TransactionType.KeyRotation, new { id, type = "KeyRotation", from = Pk(from), fee = 0, data }, id, ts, fromSk);
    }

    private void Apply(SocialIndex i, params Transaction[] txs)
    {
        var b = new Block { Height = _height++ };
        b.Transactions.AddRange(txs);
        i.Apply(b);
    }

    private (TransactionValidationService V, SocialIndex I) Setup()
    {
        var i = new SocialIndex();
        var v = new TransactionValidationService(NullLogger<TransactionValidationService>.Instance, new Key().PubKey.ToHex())
        {
            DsaBindingFor = pk => i.Binding(pk), RotationCheck = c => i.RotationError(c), PqMode = "enforce",
            PqRequiredSince = DateTimeOffset.FromUnixTimeSeconds(T0).UtcDateTime
        };
        Apply(i, Bind(_old, _oldDsa, T0 + 1, "Old name"), Bind(_new, _newDsa, T0 + 2), Bind(_fan, _fanDsa, T0 + 3), Bind(_thief, _thiefDsa, T0 + 4));
        Apply(i, Follow(_fan, _fanDsa.Sk, _old, T0 + 10), Follow(_old, _oldDsa.Sk, _idol, T0 + 11));
        return (v, i);
    }

    private static bool Valid(TransactionValidationService v, Transaction t, out string error) =>
        v.ValidateSocial(t.Id, t.Type, t.From, JsonSerializer.SerializeToElement(t.Data), t.SignPayload!, t.Signature, out error);

    [Fact]
    public void A_rotation_needs_the_old_keys_ML_DSA_signature_and_the_successors_consent()
    {
        var (v, _) = Setup();
        Valid(v, Rotation(_old, _oldDsa.Sk, _new, T0 + 100, toSk: _newDsa.Sk), out var e).Should().BeTrue(e);
        // ECDSA alone (what a quantum attacker could forge) does not rotate.
        Valid(v, Rotation(_old, null, _new, T0 + 100, toSk: _newDsa.Sk), out e).Should().BeFalse();
        Valid(v, Rotation(_old, _thiefDsa.Sk, _new, T0 + 100, toSk: _newDsa.Sk), out e).Should().BeFalse();
        // The successor must agree with its own keys: nobody can push an account onto someone else's key.
        Valid(v, Rotation(_old, _oldDsa.Sk, _new, T0 + 100, toKey: _thief, toSk: _newDsa.Sk), out e).Should().BeFalse();
        e.Should().Contain("successorSignature");
        Valid(v, Rotation(_old, _oldDsa.Sk, _new, T0 + 100, toSk: _thiefDsa.Sk), out e).Should().BeFalse();
        e.Should().Contain("successorPqSignature");
        // A successor that has not bound its ML-DSA key yet: refused.
        var fresh = new Key();
        Valid(v, Rotation(_old, _oldDsa.Sk, fresh, T0 + 100, toSk: PqSignatureTests.NewKey().Sk), out e).Should().BeFalse();
        e.Should().Contain("bind its ML-DSA key");
    }

    [Fact]
    public void After_rotating_the_old_key_signs_nothing_and_its_account_lives_on_in_the_successor()
    {
        var (v, i) = Setup();
        Apply(i, Rotation(_old, _oldDsa.Sk, _new, T0 + 100, toSk: _newDsa.Sk));

        i.RotationOf(Pk(_old))!.Successor.Should().Be(SocialTx.Key(Pk(_new)));
        i.Resolve(Pk(_old)).Should().Be(SocialTx.Key(Pk(_new)));
        i.Binding(Pk(_old))!.RetiredAt.Should().Be(T0 + 100);
        i.Profile(Pk(_new))!.Profile.Name.Should().Be("Old name");
        i.Profile(Pk(_new))!.Profile.Dsa.Should().Be(_newDsa.Dsa);
        i.Follows(Pk(_fan), Pk(_new)).Should().BeTrue();
        i.Follows(Pk(_fan), Pk(_old)).Should().BeFalse();
        i.Follows(Pk(_new), Pk(_idol)).Should().BeTrue();
        i.FollowerCount(Pk(_old)).Should().Be(0);

        // The old key, even with valid ECDSA and ML-DSA signatures, can do nothing later.
        Valid(v, Follow(_old, _oldDsa.Sk, _fan, T0 + 101), out var e).Should().BeFalse();
        e.Should().Contain("KeyRotation");
        PqBinding.Check(i.Binding(Pk(_old)), "x", (T0 + 101).ToString(), null).Should().Contain("KeyRotation");
        // ... and a replayed chain skips such a tx too.
        Apply(i, Follow(_old, _oldDsa.Sk, _fan, T0 + 102));
        i.Follows(Pk(_old), Pk(_fan)).Should().BeFalse();
        // Requests the old key signed up to the rotation stay valid (history).
        PqBinding.Check(i.Binding(Pk(_old)), "x", (T0 + 100).ToString(), null).Should().NotContain("KeyRotation");

        // Following the old key now follows the successor; rotating again is refused, both ways.
        var late = new Key();
        var lateDsa = PqSignatureTests.NewKey();
        Apply(i, Bind(late, lateDsa, T0 + 200), Follow(late, lateDsa.Sk, _old, T0 + 201));
        i.Follows(Pk(late), Pk(_new)).Should().BeTrue();
        Valid(v, Rotation(_old, _oldDsa.Sk, _thief, T0 + 300, toSk: _thiefDsa.Sk), out _).Should().BeFalse();
        Valid(v, Rotation(_thief, _thiefDsa.Sk, _new, T0 + 300, toSk: _newDsa.Sk), out e).Should().BeFalse();
        e.Should().Contain("already took over");
        // The successor can rotate on later (a chain of rotations resolves to its end).
        Valid(v, Rotation(_new, _newDsa.Sk, _thief, T0 + 300, toSk: _thiefDsa.Sk), out e).Should().BeTrue(e);
        Apply(i, Rotation(_new, _newDsa.Sk, _thief, T0 + 300, toSk: _thiefDsa.Sk));
        i.Resolve(Pk(_old)).Should().Be(SocialTx.Key(Pk(_thief)));
    }

    [Fact]
    public void The_old_keys_D_moves_in_one_rotate_row_to_the_signed_successor()
    {
        var (_, i) = Setup();
        var t = Rotation(_old, _oldDsa.Sk, _new, T0 + 100, toSk: _newDsa.Sk);
        var auth = JsonSerializer.SerializeToElement(t.Data).GetProperty("auth");
        RowAuth A() => new("POST", SocialTx.SubmitPath, auth.GetProperty("timestamp").GetString()!, auth.GetProperty("body").GetString()!,
            t.Signature, auth.GetProperty("pqSignature").GetString());
        ChainLedger.Row Row(string to, string kind = "rotate") => new("r1", Pk(_old), to, "12.5000000000", kind, t.Id, "2027-01-15T08:00:00Z", A());
        LedgerRowAuth.Check(new[] { Row(Pk(_new)) }, null, null, i.Binding, null).Should().BeNull();
        LedgerRowAuth.Check(new[] { Row(Pk(_thief)) }, null, null, i.Binding, null).Should().Contain("successor");
        LedgerRowAuth.Check(new[] { Row(Pk(_new), "transfer") }, null, null, i.Binding, null).Should().Contain("rotate row");
        // Still valid after the rotation is on chain (signed at the rotation's own time).
        Apply(i, t);
        LedgerRowAuth.Check(new[] { Row(Pk(_new)) }, null, null, i.Binding, null).Should().BeNull();
    }
}
