using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Deltanium.Blocker.Core.Models;
using Deltanium.Blocker.Services.Ledger;
using Deltanium.Blocker.Services.Utils;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using NBitcoin;
using Xunit;

namespace deltanium_blocker.Tests.Services;

/// <summary>Every row that takes D out of a user's account must carry that user's own signed request, naming it.</summary>
public class LedgerRowAuthTests
{
    private static readonly DateTime Since = new(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc);
    private const string After = "2026-12-02T10:00:00.000000Z";
    private const string Before = "2026-11-20T10:00:00.000000Z";

    private readonly Key _alice = new();
    private readonly Key _bob = new();
    private string Alice => _alice.PubKey.ToHex();
    private string Bob => _bob.PubKey.ToHex();
    private const string Store = "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    private static string Sign(Key key, string message) =>
        Convert.ToBase64String(key.Sign(new uint256(SHA256.HashData(Encoding.UTF8.GetBytes(message)))).ToDER());

    private static RowAuth Auth(Key signer, string path, object body, string ts = "1800000000")
    {
        var json = JsonSerializer.Serialize(body);
        return new RowAuth("POST", path, ts, json, Sign(signer, BalanceCheckService.SignedMessage("POST", path, ts, json)));
    }

    private static ChainLedger.Row R(string id, string? from, string to, string amount, string kind, string? refId = null,
        RowAuth? auth = null, string at = After) => new(id, from, to, amount, kind, refId, at, auth);

    [Fact]
    public void A_debit_without_the_owners_signature_is_refused_unless_it_predates_the_rule()
    {
        var rows = new[] { R("r1", Alice, Store, "0.0003", "fee:bandwidth", "file") };
        LedgerRowAuth.Check(rows, Since).Should().Contain("without the owner's signature");
        LedgerRowAuth.Check(new[] { R("r1", Alice, Store, "0.0003", "fee:bandwidth", "file", at: Before) }, Since).Should().BeNull();
    }

    [Fact]
    public void System_accounts_and_credits_need_no_user_signature()
    {
        var rows = new[]
        {
            R("r1", "pool:blocker-fees", Bob, "0.0001", "fee:tx:payout"),
            R("r2", "deltanium-treasury", Alice, "100", "topup"),
            R("r3", "escrow:f1", Store, "0.5", "escrow:release"),
            R("r4", null, "escrow:f1", "0", "term:active", "f1|1"),
        };
        LedgerRowAuth.Check(rows, Since).Should().BeNull();
    }

    [Fact]
    public void A_transfer_must_match_the_signed_recipient_and_amount()
    {
        var auth = Auth(_alice, "/api/wallet/transfer", new { toPublicKey = Bob, amount = 12.5m });
        LedgerRowAuth.Check(new[] { R("r1", Alice, Bob, "12.5000000000", "transfer", "t", auth) }, Since).Should().BeNull();
        LedgerRowAuth.Check(new[] { R("r1", Alice, Bob, "13.0000000000", "transfer", "t", auth) }, Since).Should().Contain("signed 12.5");
        LedgerRowAuth.Check(new[] { R("r1", Alice, Store, "12.5000000000", "transfer", "t", auth) }, Since).Should().Contain("recipient");
    }

    [Fact]
    public void Someone_elses_signature_or_an_edited_request_is_refused()
    {
        var byBob = Auth(_bob, "/api/wallet/transfer", new { toPublicKey = Store, amount = 1m });
        LedgerRowAuth.Check(new[] { R("r1", Alice, Store, "1", "transfer", "t", byBob) }, Since).Should().Contain("not");
        var signed = Auth(_alice, "/api/wallet/transfer", new { toPublicKey = Bob, amount = 1m });
        var edited = signed with { Body = signed.Body.Replace("1", "9") };
        LedgerRowAuth.Check(new[] { R("r1", Alice, Bob, "9", "transfer", "t", edited) }, Since).Should().NotBeNull();
    }

    [Fact]
    public void A_signature_already_used_in_an_earlier_window_is_a_replay()
    {
        var auth = Auth(_alice, "/api/wallet/transfer", new { toPublicKey = Bob, amount = 1m });
        var rows = new[] { R("r1", Alice, Bob, "1", "transfer", "t", auth) };
        LedgerRowAuth.Check(rows, Since, sig => sig == auth.Signature).Should().Contain("replay");
    }

    [Fact]
    public void A_storage_payment_must_add_up_to_each_signed_contract_and_pay_its_Store()
    {
        var body = new
        {
            fileId = "f1", fileSize = 1000,
            placements = new object[]
            {
                new { storeNodeId = "s1", contract = new { content = new { contractId = "c1", appPublicKey = Alice, storageNodePublicKey = Store, totalFee = "0.0500000000" } } },
                new { storeNodeId = "s2", contract = new { content = new { contractId = "c2", appPublicKey = Alice, storageNodePublicKey = Bob, totalFee = "0.0500000000" } } },
            }
        };
        var auth = Auth(_alice, "/api/storedfile/pay", body);
        ChainLedger.Row[] Split(string c, string store, string node = "0.03995") => new[]
        {
            R(c + "a", Alice, store, node, "fee:storage", c, auth),
            R(c + "b", Alice, "treasury:network-fund", "0.005", "fee:storage", c, auth),
            R(c + "c", Alice, "treasury:protocol-ops", "0.005", "fee:storage", c, auth),
            R(c + "d", Alice, "pool:blocker-fees", "0.00005", "fee:storage", c, auth),
        };
        LedgerRowAuth.Check(Split("c1", Store).Concat(Split("c2", Bob)).ToList(), Since).Should().BeNull();
        LedgerRowAuth.Check(Split("c1", Bob).ToList(), Since).Should().Contain("no row pays the Store");
        LedgerRowAuth.Check(Split("c1", Store, "0.04995").ToList(), Since).Should().Contain("for contract c1");
        LedgerRowAuth.Check(Split("c9", Store).ToList(), Since).Should().Contain("not among the signed placements");
    }

    [Fact]
    public void A_tip_and_a_subscription_take_only_what_was_signed()
    {
        var tip = Auth(_alice, "/api/tip", new { toPublicKey = Bob, amount = 10m });
        LedgerRowAuth.Check(new[]
        {
            R("t1", Alice, Bob, "9", "fee:creator", "tip-1", tip),
            R("t2", Alice, "treasury:network-fund", "0.3", "fee:creator", "tip-1", tip),
            R("t3", Alice, "treasury:protocol-ops", "0.7", "fee:creator", "tip-1", tip),
        }, Since).Should().BeNull();

        var noAmount = Auth(_alice, "/api/subscription/subscribe", new { creatorPublicKey = Bob, months = 1 });
        LedgerRowAuth.Check(new[] { R("s1", Alice, Bob, "900", "fee:creator", "sub", noAmount) }, Since).Should().Contain("no amount");
        var sub = Auth(_alice, "/api/subscription/subscribe", new { creatorPublicKey = Bob, months = 1, amount = 1000m });
        LedgerRowAuth.Check(new[]
        {
            R("s1", Alice, Bob, "900", "fee:creator", "sub", sub),
            R("s2", Alice, "treasury:network-fund", "30", "fee:creator", "sub", sub),
            R("s3", Alice, "treasury:protocol-ops", "70", "fee:creator", "sub", sub),
        }, Since).Should().BeNull();
    }

    [Fact]
    public void A_signature_for_one_thing_cannot_pay_for_another()
    {
        var tip = Auth(_alice, "/api/tip", new { toPublicKey = Store, amount = 1m });
        LedgerRowAuth.Check(new[] { R("b1", Alice, Store, "1", "fee:bandwidth", "file", tip) }, Since).Should().Contain("fee:creator");
        var unknown = Auth(_alice, "/api/storedfile/register-replicas", new { fileId = "f" });
        LedgerRowAuth.Check(new[] { R("e1", Alice, "escrow:f", "1", "escrow:fund", "f", unknown) }, Since).Should().Contain("does not authorise");
    }

    [Fact]
    public void A_tx_fee_is_at_most_the_signed_fee_and_for_that_tx()
    {
        var auth = Auth(_alice, "/api/tx/submit", new { id = "tx-1", type = "Follow", from = Alice, fee = 1m });
        LedgerRowAuth.Check(new[] { R("f1", Alice, "pool:blocker-fees", "0.8", "fee:tx", "tx-1", auth),
                                    R("f2", Alice, "treasury:network-fund", "0.2", "fee:tx", "tx-1", auth) }, Since).Should().BeNull();
        LedgerRowAuth.Check(new[] { R("f1", Alice, "pool:blocker-fees", "2", "fee:tx", "tx-1", auth) }, Since).Should().Contain("fee of 1");
        LedgerRowAuth.Check(new[] { R("f1", Alice, "pool:blocker-fees", "1", "fee:tx", "tx-2", auth) }, Since).Should().Contain("not for the signed tx");
    }

    [Fact]
    public void A_bond_moves_only_with_its_nodes_signature()
    {
        var deposit = Auth(_alice, "/api/wallet/bond/deposit", new { amount = 500m });
        LedgerRowAuth.Check(new[] { R("d1", Alice, "bond:" + Alice, "500", "bond:deposit", null, deposit) }, Since).Should().BeNull();
        var withdraw = Auth(_alice, "/api/wallet/bond/withdraw", new { amount = 200m });
        LedgerRowAuth.Check(new[] { R("w1", "bond:" + Alice, Alice, "200", "bond:withdraw", null, withdraw) }, Since).Should().BeNull();
        LedgerRowAuth.Check(new[] { R("x1", "bond:" + Alice, "treasury:network-fund", "50", "slash") }, Since)
            .Should().Contain("without the owner's signature");
    }

    [Fact]
    public void Validation_refuses_unsigned_debits_in_enforce_mode_and_only_logs_in_warn_mode()
    {
        var central = new Key();
        var rows = "[{\"id\":\"r1\",\"from\":\"" + Alice + "\",\"to\":\"" + Store + "\",\"amount\":\"0.0003000000\",\"kind\":\"fee:bandwidth\",\"refId\":\"f\",\"at\":\"" + After + "\"}]";
        const string id = "lr-000000000001-0000";
        var payload = TransactionValidationService.LedgerRowsSignPayload(id, 1_800_000_000, 1, 0, 1, rows);
        var data = JsonDocument.Parse(JsonSerializer.Serialize(new { anchorSeq = 1, part = 0, parts = 1, rows })).RootElement;
        var req = new BlockerTxRequest(id, "LedgerRows", central.PubKey.ToHex(), "", data, 1_800_000_000, "0.0000000000",
            Sign(central, payload), payload, null);
        var sut = new TransactionValidationService(NullLogger<TransactionValidationService>.Instance, central.PubKey.ToHex())
        {
            LedgerAuthMode = "enforce", LedgerAuthSince = Since
        };
        sut.ValidateLedgerRows(req, out var error).Should().BeFalse();
        error.Should().Contain("without the owner's signature");
        sut.LedgerAuthMode = "warn";
        sut.ValidateLedgerRows(req, out _).Should().BeTrue();
    }
}
