using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Deltanium.Blocker.Core;
using Deltanium.Blocker.Core.Models;
using Deltanium.Blocker.Services;
using Deltanium.Blocker.Services.Ledger;
using Deltanium.Blocker.Services.Utils;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using NBitcoin;
using Xunit;
using Block = Deltanium.Blocker.Core.Block;

namespace deltanium_blocker.Tests.Services;

internal static class TestSetup
{
    /// <summary>Tests sign as Central with throwaway keys and timestamps in 2027; the network's system PQ date must not
    /// change what they check. <see cref="SystemPqTests"/> sets it itself.</summary>
    [ModuleInitializer]
    internal static void Init() => SystemPq.RequiredSince = null;
}

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class SystemPqStatic { public const string Name = "SystemPqStatic"; }

/// <summary>
/// System keys sign twice: ECDSA and ML-DSA-87 (key from the secp256k1 private key, context "deltanium/system v1").
/// From SystemPq.RequiredSince, blocks (creator and Central's slot), Central's txs and Super Admin's signatures need both.
/// </summary>
[Collection(SystemPqStatic.Name)]
public sealed class SystemPqTests : IDisposable
{
    private const long T0 = 1_800_000_000;
    private readonly Key _central = new(), _superAdmin = new(), _creator = new();
    private readonly string? _oldCentral = SystemPq.CentralDsa, _oldSa = SystemPq.SuperAdminDsa;
    private string Hex(Key k) => Convert.ToHexString(k.ToBytes()).ToLowerInvariant();

    public SystemPqTests()
    {
        SystemPq.RequiredSince = DateTimeOffset.FromUnixTimeSeconds(T0).UtcDateTime;
        SystemPq.CentralDsa = SystemPq.PublicKey(Hex(_central));
        SystemPq.SuperAdminDsa = SystemPq.PublicKey(Hex(_superAdmin));
    }

    public void Dispose()
    {
        SystemPq.RequiredSince = null;
        SystemPq.CentralDsa = _oldCentral;
        SystemPq.SuperAdminDsa = _oldSa;
    }

    private static string Ecdsa(Key k, string message) =>
        Convert.ToBase64String(k.Sign(new uint256(SHA256.HashData(Encoding.UTF8.GetBytes(NetworkScope.Scope(message))))).ToDER());

    [Fact]
    public void The_ML_DSA_key_comes_from_the_private_key_and_signs_only_as_a_system_key()
    {
        // Same vector as ops/testnet-sim/pqsign {"op":"syspub"} and Central's SystemPq.
        SystemPq.Hash(SystemPq.PublicKey("0000000000000000000000000000000000000000000000000000000000000001"))
            .Should().Be("e9ebae6652e95ff43ea36cb456a0e917322c776df38814be18957085e9f9b774");
        var dsa = SystemPq.PublicKey(Hex(_central));
        SystemPq.PublicKey(Hex(_central)).Should().Be(dsa);
        var sig = SystemPq.Sign(Hex(_central), "hello");
        SystemPq.Verify(dsa, "hello", sig).Should().BeTrue();
        SystemPq.Verify(dsa, "hello!", sig).Should().BeFalse();
        SystemPq.Verify(SystemPq.PublicKey(Hex(_superAdmin)), "hello", sig).Should().BeFalse();
        // A user-request ML-DSA verifier (context "deltanium/request v1") does not take it.
        PqSignature.Verify(dsa, "hello", sig).Should().BeFalse();
    }

    private Block Built(long ts, bool centralPq = true, bool creatorPq = true, Key? signingCentral = null)
    {
        var b = new Block
        {
            PreviousId = "prev", Height = 5, Timestamp = ts, CreatorPublicKey = _creator.PubKey.ToHex(),
            SlotIssuedAt = ts - 5, SlotExpiresAt = ts + 30, SlotNonce = "n1", SlotBound = true,
            CreatorDsa = SystemPq.PublicKey(Hex(_creator))
        };
        b = b with { CentralAuthorizationSignature = Ecdsa(_central, Block.SlotMessage(b)) };
        if (centralPq) b = b with { CentralAuthorizationPqSignature = SystemPq.Sign(Hex(signingCentral ?? _central), Block.SlotPqMessage(b)) };
        var id = Block.Hash(Block.IdPayload(b));
        b = b with { Id = id, CreatorSignature = Ecdsa(_creator, id) };
        return creatorPq ? b with { CreatorPqSignature = SystemPq.Sign(Hex(_creator), id) } : b;
    }

    [Fact]
    public void Once_required_a_block_needs_Centrals_and_its_creators_ML_DSA_signatures()
    {
        SystemPq.CheckBlock(Built(T0 + 10)).Should().BeNull();
        SystemPq.CheckBlock(Built(T0 + 10, creatorPq: false)).Should().Contain("creator's ML-DSA");
        SystemPq.CheckBlock(Built(T0 + 10, centralPq: false)).Should().Contain("Central's ML-DSA");
        SystemPq.CheckBlock(Built(T0 + 10, signingCentral: new Key())).Should().Contain("Central's ML-DSA");
        SystemPq.CheckBlock(Built(T0 + 10) with { CreatorDsa = "" }).Should().Contain("creator's ML-DSA key");
        // Another creator ML-DSA key than the one Central's slot names: refused (forging the creator's ECDSA key is not enough).
        var other = new Key();
        var b = Built(T0 + 10);
        var swapped = b with { CreatorDsa = SystemPq.PublicKey(Hex(other)), CreatorPqSignature = SystemPq.Sign(Hex(other), b.Id) };
        SystemPq.CheckBlock(swapped).Should().Contain("Central's ML-DSA");
    }

    [Fact]
    public void Before_the_date_blocks_need_nothing_new_but_an_earlier_timestamp_after_a_required_tip_does_not_skip_it()
    {
        SystemPq.CheckBlock(Built(T0 - 10, centralPq: false, creatorPq: false)).Should().BeNull();
        SystemPq.CheckBlock(Built(T0 - 10, centralPq: false, creatorPq: false), tipTimestamp: T0 + 1).Should().NotBeNull();
        SystemPq.RequiredSince = null;
        SystemPq.CheckBlock(Built(T0 + 10, centralPq: false, creatorPq: false)).Should().BeNull();
    }

    private static BlockerTxRequest Rows(Key central, long ts, string? pq)
    {
        const string rows = "[{\"id\":\"r1\",\"from\":\"alice\",\"to\":\"bob\",\"amount\":\"1.0000000000\",\"kind\":\"transfer\",\"refId\":\"x\",\"at\":\"2026-11-27T06:02:59.241716Z\"}]";
        const string id = "lr-000000000001-0000";
        var payload = TransactionValidationService.LedgerRowsSignPayload(id, ts, 1, 0, 1, rows);
        var data = JsonDocument.Parse(JsonSerializer.Serialize(new { anchorSeq = 1, part = 0, parts = 1, rows })).RootElement;
        return new BlockerTxRequest(id, "LedgerRows", central.PubKey.ToHex(), "", data, ts, "0.0000000000", Ecdsa(central, payload), payload, null,
            PqSignature: pq);
    }

    private TransactionValidationService Validator() =>
        new(NullLogger<TransactionValidationService>.Instance, _central.PubKey.ToHex(), _superAdmin.PubKey.ToHex()) { PqRequiredSince = null };

    [Fact]
    public void Centrals_LedgerRows_and_StorageTerm_need_its_ML_DSA_signature_once_required()
    {
        var v = Validator();
        var ok = Rows(_central, T0 + 5, null);
        v.ValidateLedgerRows(ok with { PqSignature = SystemPq.Sign(Hex(_central), ok.SignPayload) }, out var error).Should().BeTrue(error);
        v.ValidateLedgerRows(ok, out error).Should().BeFalse();
        error.Should().Contain("ML-DSA");
        v.ValidateLedgerRows(ok with { PqSignature = SystemPq.Sign(Hex(_superAdmin), ok.SignPayload) }, out _).Should().BeFalse();
        v.ValidateLedgerRows(Rows(_central, T0 - 5, null), out error).Should().BeTrue(error);

        const string terms = "[{\"fileId\":\"f1\",\"status\":\"active\",\"paidUntil\":1800000000,\"deleteAfter\":1803196800,\"blocks\":[\"b0\"]}]";
        var payload = TransactionValidationService.StorageTermSignPayload("st-1", T0 + 5, terms);
        var data = JsonDocument.Parse(JsonSerializer.Serialize(new { terms, count = 1 })).RootElement;
        var term = new BlockerTxRequest("st-1", "StorageTerm", _central.PubKey.ToHex(), "", data, T0 + 5, "0.0000000000",
            Ecdsa(_central, payload), payload, null);
        v.ValidateStorageTerm(term, out error).Should().BeFalse();
        v.ValidateStorageTerm(term with { PqSignature = SystemPq.Sign(Hex(_central), payload) }, out error).Should().BeTrue(error);
    }

    [Fact]
    public void A_TopUp_needs_Centrals_and_Super_Admins_ML_DSA_signatures_once_required()
    {
        var v = Validator();
        const string payload = "TOPUP|order-1|buyer|25.0000000000";
        var data = JsonDocument.Parse("{\"orderId\":\"order-1\",\"dCredited\":25}").RootElement;
        var req = new BlockerTxRequest("order-1", "TopUp", _central.PubKey.ToHex(), new Key().PubKey.ToHex(), data, T0 + 5, "0",
            Ecdsa(_central, payload), payload, Ecdsa(_superAdmin, payload),
            PqSignature: SystemPq.Sign(Hex(_central), payload), SuperAdminPqSignature: SystemPq.Sign(Hex(_superAdmin), payload));
        v.ValidateTopUp(req, out var error).Should().BeTrue(error);
        v.ValidateTopUp(req with { SuperAdminPqSignature = null }, out error).Should().BeFalse();
        error.Should().Contain("Super Admin");
        v.ValidateTopUp(req with { PqSignature = null }, out error).Should().BeFalse();
        error.Should().Contain("Central");
        // Super Admin's ML-DSA key signing in Central's place: refused.
        v.ValidateTopUp(req with { PqSignature = req.SuperAdminPqSignature }, out _).Should().BeFalse();
        v.ValidateTopUp(req with { Timestamp = T0 - 5, PqSignature = null, SuperAdminPqSignature = null }, out error).Should().BeTrue(error);
    }

    [Fact]
    public void Paying_a_redemption_needs_Super_Admins_ML_DSA_signature_once_required()
    {
        const string body = "REDEEM|rd-1|alice|10.0000000000|paid";
        ChainLedger.Row Paid(string at, string? pq) => new("r2", LedgerSystemRules.RedemptionHold, LedgerSystemRules.Issuance, "10.0000000000",
            "redeem:paid", "rd-1", at, new RowAuth("SUPERADMIN", "/api/wallet/admin/redemption/paid", "", body, Ecdsa(_superAdmin, body), pq));
        var ctx = new LedgerContext
        {
            SuperAdminPublicKey = _superAdmin.PubKey.ToHex(),
            RedeemHold = id => id == "rd-1" ? ("alice", 10m) : null
        };
        var at = DateTimeOffset.FromUnixTimeSeconds(T0 + 60).UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ");
        var before = DateTimeOffset.FromUnixTimeSeconds(T0 - 60).UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ");
        LedgerSystemRules.Check(new[] { Paid(at, SystemPq.Sign(Hex(_superAdmin), body)) }, null, ctx).Should().BeNull();
        LedgerSystemRules.Check(new[] { Paid(at, null) }, null, ctx).Should().Contain("ML-DSA");
        LedgerSystemRules.Check(new[] { Paid(at, SystemPq.Sign(Hex(_central), body)) }, null, ctx).Should().Contain("ML-DSA");
        LedgerSystemRules.Check(new[] { Paid(before, null) }, null, ctx).Should().BeNull();
    }
}
