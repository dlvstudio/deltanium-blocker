using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Deltanium.Blocker.Core;
using Deltanium.Blocker.Services.Ledger;
using Deltanium.Blocker.Services.Social;
using FluentAssertions;
using NBitcoin;
using Xunit;
using Block = Deltanium.Blocker.Core.Block;
using Transaction = Deltanium.Blocker.Core.Transaction;

namespace deltanium_blocker.Tests.Services;

/// <summary>Profiles and follows are on chain: each is the key's own signed request, and every Blocker indexes them.</summary>
public class SocialTests
{
    private readonly Key _alice = new(), _bob = new(), _carol = new();

    private static string Sign(Key key, string message) =>
        Convert.ToBase64String(key.Sign(new uint256(SHA256.HashData(Encoding.UTF8.GetBytes(NetworkScope.Scope(message))))).ToDER());

    /// <summary>The tx Central forwards: the user's signed POST /api/tx/submit in data.auth.</summary>
    private static Transaction Tx(Key signer, TransactionType type, object body, string? id = null, string? from = null)
    {
        id ??= Guid.NewGuid().ToString("N");
        var json = JsonSerializer.Serialize(body);
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
        var message = BalanceCheckService.SignedMessage("POST", SocialTx.SubmitPath, ts, json);
        return new Transaction
        {
            Id = id, Type = type, From = from ?? signer.PubKey.ToHex(), Timestamp = long.Parse(ts),
            Data = JsonSerializer.Deserialize<Dictionary<string, object>>(JsonSerializer.Serialize(new
            {
                auth = new { method = "POST", path = SocialTx.SubmitPath, timestamp = ts, body = json }
            }))!,
            SignPayload = message, Signature = Sign(signer, message)
        };
    }

    private static Transaction Profile(Key k, object profile, string? id = null)
    {
        id ??= Guid.NewGuid().ToString("N");
        return Tx(k, TransactionType.ProfileUpdate, new { id, type = "ProfileUpdate", from = k.PubKey.ToHex(), fee = 1, data = new { profile } }, id);
    }

    private static Transaction Follow(Key k, Key target, bool follow = true)
    {
        var id = Guid.NewGuid().ToString("N");
        var type = follow ? TransactionType.Follow : TransactionType.Unfollow;
        return Tx(k, type, new { id, type = type.ToString(), from = k.PubKey.ToHex(), to = target.PubKey.ToHex(), fee = 1 }, id);
    }

    private static bool Ok(Transaction t, out string error) => SocialTx.TryRead(t, out _, out error);

    [Fact]
    public void A_profile_is_what_the_key_signed_and_nothing_else()
    {
        Ok(Profile(_alice, new { name = "Ánh Dương", bio = "hi", avatar = "file123", birthDate = "1990-02-03" }), out _).Should().BeTrue();

        var t = Profile(_alice, new { name = "Alice" });
        Ok(t with { From = _bob.PubKey.ToHex() }, out var e).Should().BeFalse();           // someone else's tx
        e.Should().Contain("did not sign");
        Ok(t with { Id = "other" }, out e).Should().BeFalse();                              // re-used under another id
        e.Should().Contain("another tx id");
        Ok(t with { SignPayload = t.SignPayload + "x" }, out e).Should().BeFalse();
        Ok(Tx(_alice, TransactionType.ProfileUpdate, new { id = "p", type = "Follow", from = _alice.PubKey.ToHex() }, "p"), out e).Should().BeFalse();
        e.Should().Contain("not a ProfileUpdate");
        Ok(Profile(_alice, new { name = new string('x', 65) }), out e).Should().BeFalse();
        Ok(Profile(_alice, new { birthDate = "03/02/1990" }), out e).Should().BeFalse();
        e.Should().Contain("yyyy-MM-dd");
    }

    [Fact]
    public void A_follow_names_a_real_key_other_than_the_follower()
    {
        Ok(Follow(_alice, _bob), out _).Should().BeTrue();
        Ok(Tx(_alice, TransactionType.Follow, new { id = "f", type = "Follow", from = _alice.PubKey.ToHex(), to = "02nothex" }, "f"), out var e).Should().BeFalse();
        e.Should().Contain("public key");
        Ok(Tx(_alice, TransactionType.Follow, new { id = "g", type = "Follow", from = _alice.PubKey.ToHex(), to = _alice.PubKey.ToHex() }, "g"), out e).Should().BeFalse();
        e.Should().Contain("itself");
    }

    [Fact]
    public void Every_Blocker_builds_the_same_profiles_and_follow_graph_from_the_chain()
    {
        var chain = new List<Block>
        {
            new() { Height = 1, Transactions = { Profile(_alice, new { name = "Ánh Dương" }), Follow(_bob, _alice), Follow(_carol, _alice) } },
            new() { Height = 2, Transactions = { Profile(_alice, new { name = "Alice", bio = "new" }), Profile(_bob, new { name = "Bob" }), Follow(_carol, _alice, follow: false) } },
            // A tx that does not check out (the payload was edited) is ignored.
            new() { Height = 3, Transactions = { Profile(_carol, new { name = "Carol" }) with { SignPayload = "x" } } },
        };
        var index = new SocialIndex();
        index.Sync(chain);

        index.Profile(_alice.PubKey.ToHex())!.Profile.Should().Be(new SocialProfile("Alice", "new", null, null));
        index.Profile(_carol.PubKey.ToHex()).Should().BeNull();
        index.Followers(_alice.PubKey.ToHex()).Select(f => f.PublicKey).Should().Equal(SocialTx.Key(_bob.PubKey.ToHex()));
        index.Following(_carol.PubKey.ToHex()).Should().BeEmpty();
        index.Follows(_bob.PubKey.ToHex(), _alice.PubKey.ToHex().ToUpperInvariant()).Should().BeTrue();
        index.Follows(_carol.PubKey.ToHex(), _alice.PubKey.ToHex()).Should().BeFalse();   // unfollowed
        index.Follows(_alice.PubKey.ToHex(), _bob.PubKey.ToHex()).Should().BeFalse();
        index.FollowerCount(_alice.PubKey.ToHex().ToUpperInvariant()).Should().Be(1);
        index.Search("anh", 10).Should().BeEmpty();                 // renamed to Alice
        index.Search("ALI", 10).Single().PublicKey.Should().Be(SocialTx.Key(_alice.PubKey.ToHex()));
        index.Recent(10).Select(p => p.Profile.Name).Should().Equal("Bob", "Alice");

        var other = new SocialIndex();
        other.Sync(chain.Take(1).ToList());
        other.Search("anh duong", 10).Should().HaveCount(1);          // accents ignored
        other.Sync(chain);
        other.Profile(_alice.PubKey.ToHex()).Should().BeEquivalentTo(index.Profile(_alice.PubKey.ToHex()));
    }
}
