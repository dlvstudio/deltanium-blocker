using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Deltanium.Blocker.Core;
using Deltanium.Blocker.Services.Ledger;
using FluentAssertions;
using NBitcoin;
using Xunit;
using Transaction = Deltanium.Blocker.Core.Transaction;
using Block = Deltanium.Blocker.Core.Block;

namespace deltanium_blocker.Tests.Services;

/// <summary>D leaving a system account needs the party allowed to move it, on chain; and no account goes below zero.</summary>
public class LedgerSystemRulesTests
{
    private static readonly DateTime Since = new(2026, 12, 1, 4, 0, 0, DateTimeKind.Utc);
    private const string After = "2026-12-01T10:00:00.000000Z";
    private const string Before = "2026-11-20T10:00:00.000000Z";
    private const string Issuance = "deltanium-treasury";
    private const string Hold = "treasury:redemption-hold";
    private const string Alice = "02aa00000000000000000000000000000000000000000000000000000000000001";
    private const string Bob = "02bb00000000000000000000000000000000000000000000000000000000000002";
    private const string Blocker = "03cc00000000000000000000000000000000000000000000000000000000000003";
    private readonly Key _superAdmin = new();

    private static ChainLedger.Row R(string id, string? from, string? to, string amount, string kind, string? refId = null,
        RowAuth? auth = null, string at = After) => new(id, from, to, amount, kind, refId, at, auth);

    private static Transaction TopUpTx(string id, string to, decimal d) => new()
    {
        Id = id, Type = TransactionType.TopUp, To = to,
        Data = JsonSerializer.Deserialize<Dictionary<string, object>>(JsonSerializer.Serialize(new { orderId = id, dCredited = d }))!
    };

    private LedgerContext Ctx(Dictionary<string, decimal>? balances = null, IEnumerable<Transaction>? txs = null,
        string[]? usedTopUps = null, Dictionary<string, (string, decimal)>? holds = null) => new()
    {
        BalancesBefore = balances,
        FindTx = id => txs?.FirstOrDefault(t => t.Id == id),
        IsBlockCreator = k => k == Blocker,
        TopUpUsed = id => usedTopUps?.Contains(id) == true,
        RedeemHold = id => holds != null && holds.TryGetValue(id, out var h) ? h : null,
        SuperAdminPublicKey = _superAdmin.PubKey.ToHex()
    };

    [Fact]
    public void Issuance_pays_out_only_a_TopUp_on_chain_once_to_its_buyer_for_its_amount()
    {
        var txs = new[] { TopUpTx("o1", Alice, 97_000m) };
        LedgerSystemRules.Check(new[] { R("r", Issuance, Alice, "97000.0000000000", "topup", "o1") }, Since, Ctx(txs: txs)).Should().BeNull();
        LedgerSystemRules.Check(new[] { R("r", Issuance, Alice, "1000000", "topup", "o1") }, Since, Ctx(txs: txs)).Should().Contain("credits 97000");
        LedgerSystemRules.Check(new[] { R("r", Issuance, Bob, "97000", "topup", "o1") }, Since, Ctx(txs: txs)).Should().Contain("another buyer");
        LedgerSystemRules.Check(new[] { R("r", Issuance, Alice, "97000", "topup", "o2") }, Since, Ctx(txs: txs)).Should().Contain("no TopUp");
        LedgerSystemRules.Check(new[] { R("r", Issuance, Alice, "97000", "topup", "o1") }, Since, Ctx(txs: txs, usedTopUps: new[] { "o1" }))
            .Should().Contain("already credited");
        LedgerSystemRules.Check(new[] { R("a", Issuance, Alice, "97000", "topup", "o1"), R("b", Issuance, Alice, "97000", "topup", "o1") },
            Since, Ctx(txs: txs)).Should().Contain("already credited");
        LedgerSystemRules.Check(new[] { R("r", Issuance, Alice, "5", "grant") }, Since, Ctx(txs: txs)).Should().Contain("only top-ups");
    }

    [Fact]
    public void The_network_fund_and_protocol_ops_have_no_way_to_spend()
    {
        LedgerSystemRules.Check(new[] { R("r", "treasury:network-fund", Alice, "10", "grant") }, Since, Ctx()).Should().Contain("no signed way");
        LedgerSystemRules.Check(new[] { R("r", "treasury:protocol-ops", Alice, "10", "anything") }, Since, Ctx()).Should().Contain("no signed way");
        LedgerSystemRules.Check(new[] { R("r", "treasury:network-fund", "escrow:f", "10", "escrow:fund", at: Before) }, Since, Ctx())
            .Should().BeNull(); // history
    }

    [Fact]
    public void The_fee_pool_pays_only_Block_Creators()
    {
        LedgerSystemRules.Check(new[] { R("r", "pool:blocker-fees", Blocker, "0.0001", "fee:tx:payout") }, Since, Ctx()).Should().BeNull();
        LedgerSystemRules.Check(new[] { R("r", "pool:blocker-fees", Alice, "0.0001", "fee:tx:payout") }, Since, Ctx()).Should().Contain("Block Creators");
        LedgerSystemRules.Check(new[] { R("r", "pool:blocker-fees", Blocker, "0.0001", "transfer") }, Since, Ctx()).Should().NotBeNull();
    }

    private RowAuth SuperAdmin(string body) => new("SUPERADMIN", "/api/wallet/admin/redemption/paid", "", body,
        Convert.ToBase64String(_superAdmin.Sign(new uint256(SHA256.HashData(Encoding.UTF8.GetBytes(body)))).ToDER()));

    [Fact]
    public void A_held_redemption_is_paid_only_with_Super_Admins_signature_or_returned_whole_to_who_asked()
    {
        var holds = new Dictionary<string, (string, decimal)> { ["red1"] = (Alice, 200_000m) };
        var payload = $"REDEEM|red1|{Alice}|200000.0000000000|198000.00";
        var paid = new[]
        {
            R("p", Hold, Issuance, "198000", "redeem:paid", "red1", SuperAdmin(payload)),
            R("f", Hold, "treasury:protocol-ops", "2000", "redeem:fee", "red1", SuperAdmin(payload)),
        };
        LedgerSystemRules.Check(paid, Since, Ctx(holds: holds)).Should().BeNull();
        LedgerSystemRules.Check(paid.Select(r => r with { Auth = null }).ToList(), Since, Ctx(holds: holds)).Should().Contain("Super Admin");
        var forged = new RowAuth("SUPERADMIN", "x", "", payload, Convert.ToBase64String(new Key().Sign(
            new uint256(SHA256.HashData(Encoding.UTF8.GetBytes(payload)))).ToDER()));
        LedgerSystemRules.Check(paid.Select(r => r with { Auth = forged }).ToList(), Since, Ctx(holds: holds)).Should().Contain("Super Admin");
        LedgerSystemRules.Check(new[] { paid[0] }, Since, Ctx(holds: holds)).Should().Contain("holds 200000");

        LedgerSystemRules.Check(new[] { R("x", Hold, Alice, "200000", "redeem:reject", "red1") }, Since, Ctx(holds: holds)).Should().BeNull();
        LedgerSystemRules.Check(new[] { R("x", Hold, Bob, "200000", "redeem:reject", "red1") }, Since, Ctx(holds: holds)).Should().Contain("goes back");
        LedgerSystemRules.Check(new[] { R("x", Hold, Alice, "1", "redeem:reject", "nope") }, Since, Ctx(holds: holds)).Should().Contain("no redemption");
    }

    [Fact]
    public void No_account_may_spend_more_than_it_has()
    {
        var balances = new Dictionary<string, decimal> { [Alice] = 5m, ["escrow:f1"] = 0.5m };
        LedgerSystemRules.Check(new[] { R("r", Alice, Bob, "10", "transfer") }, Since, Ctx(balances)).Should().Contain("spends more");
        LedgerSystemRules.Check(new[] { R("r", "escrow:f1", Bob, "0.6", "escrow:release") }, Since, Ctx(balances)).Should().Contain("spends more");
        LedgerSystemRules.Check(new[] { R("r", "escrow:f1", Bob, "0.5", "escrow:release") }, Since, Ctx(balances)).Should().BeNull();
        LedgerSystemRules.Check(new[] { R("c", "pool:blocker-fees", Alice, "5", "x", at: Before), R("r", Alice, Bob, "10", "transfer") },
            Since, Ctx(balances)).Should().BeNull();                       // a credit earlier in the window covers it
        LedgerSystemRules.Check(new[] { R("r", Alice, Bob, "10", "transfer") }, Since, Ctx()).Should().BeNull(); // balances unknown
    }

    [Fact]
    public void The_chain_ledger_knows_TopUps_credited_and_redemptions_held_and_balances_before_a_pending_window()
    {
        var ledger = new ChainLedger();
        var rows1 = JsonSerializer.Serialize(new[] { R("a", Issuance, Alice, "100.0000000000", "topup", "o1"),
                                                     R("b", Alice, Hold, "40.0000000000", "redeem:hold", "red1") });
        Transaction Window(long seq, string rows) => new()
        {
            Id = $"lr-{seq}", Type = TransactionType.LedgerRows,
            Data = JsonSerializer.Deserialize<Dictionary<string, object>>(JsonSerializer.Serialize(new { anchorSeq = seq, part = 0, parts = 1, rows }))!
        };
        ledger.Apply(new Block { Height = 1, Transactions = new() { Window(1, rows1) } });
        ledger.TopUpUsed("o1").Should().BeTrue();
        ledger.RedeemHold("red1").Should().Be((Alice, 40m));

        var rows2 = JsonSerializer.Serialize(new[] { R("c", Alice, Bob, "10.0000000000", "transfer") });
        var before3 = ledger.Before(3, new[] { Window(2, rows2) });
        before3.AppliedSeq.Should().Be(2);
        before3.BalanceOf(Alice).Should().Be(50m);
        ledger.AppliedSeq.Should().Be(1);                                   // the real ledger is untouched
        ledger.Before(4, Array.Empty<Transaction>()).AppliedSeq.Should().Be(1); // window 2 and 3 missing: unknown
    }
}
