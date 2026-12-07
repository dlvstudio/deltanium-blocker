using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using Deltanium.Blocker.Core;

namespace Deltanium.Blocker.Services.Ledger
{
    /// <summary>What a Blocker knows when checking a LedgerRows window: the chain (and pending txs) around it.</summary>
    public sealed class LedgerContext
    {
        /// <summary>Balances just before this window; null when an earlier window is not here yet (no overdraft check).</summary>
        public IReadOnlyDictionary<string, decimal>? BalancesBefore { get; init; }
        /// <summary>A tx in the chain or pending (mempool, or earlier in the same block), by id.</summary>
        public Func<string, Transaction?> FindTx { get; init; } = _ => null;
        /// <summary>Did this key create a block in the chain?</summary>
        public Func<string, bool> IsBlockCreator { get; init; } = _ => false;
        public Func<string, bool> TopUpUsed { get; init; } = _ => false;
        public Func<string, (string From, decimal Amount)?> RedeemHold { get; init; } = _ => null;
        public string? SuperAdminPublicKey { get; init; }
    }

    /// <summary>
    /// D leaving a system account needs the party allowed to move it, on chain, just as a user's D needs the user:
    /// <list type="bullet">
    /// <item>Issuance (deltanium-treasury): only a <c>topup</c> row that matches a TopUp tx on chain (signed by Central
    /// and Super Admin): same id (refId), same buyer, same amount, credited once.</item>
    /// <item>Network fund, protocol ops: nothing spends them (no signed way to yet).</item>
    /// <item>Blocker fee pool: only <c>fee:tx:payout</c> to a key that created a block.</item>
    /// <item>Redemption hold: <c>redeem:reject</c> back to the requester, all of it; <c>redeem:paid</c> (to issuance)
    /// and <c>redeem:fee</c> (to protocol ops) only with Super Admin's signature over the redemption, adding up to it.</item>
    /// <item>Escrows (former storage payments) pay out what they hold.</item>
    /// </list>
    /// And no account (except issuance) may end a window below zero. Rows before <c>since</c> are history and exempt.
    /// </summary>
    public static class LedgerSystemRules
    {
        public const string Issuance = LedgerRowAuth.IssuanceAccount;
        public const string NetworkFund = "treasury:network-fund";
        public const string ProtocolOps = "treasury:protocol-ops";
        public const string RedemptionHold = "treasury:redemption-hold";

        public static string? Check(IReadOnlyList<ChainLedger.Row> rows, DateTime? since, LedgerContext ctx)
        {
            var live = rows.Where(r => !LedgerRowAuth.Exempt(r, since) && Amount(r) > 0).ToList();
            var topUpsHere = new HashSet<string>(StringComparer.Ordinal);
            foreach (var r in live.Where(r => r.From != null && LedgerRowAuth.Owner(r.From) == null))
            {
                var err = r.From switch
                {
                    Issuance => TopUp(r, ctx, topUpsHere),
                    NetworkFund or ProtocolOps => $"{r.From} has no signed way to spend",
                    RedemptionHold => Redemption(r, rows, ctx),
                    _ when r.From!.StartsWith("pool:", StringComparison.Ordinal) =>
                        r.Kind == "fee:tx:payout" && ctx.IsBlockCreator(r.To ?? "") ? null : "a fee pool pays only Block Creators (fee:tx:payout)",
                    _ when r.From!.StartsWith("escrow:", StringComparison.Ordinal) => null,
                    _ => $"{r.From} is not an account D can leave"
                };
                if (err != null) return $"row {r.Id} ({r.Kind}): {err}";
            }
            return Overdraft(rows, live, ctx);
        }

        private static string? TopUp(ChainLedger.Row r, LedgerContext ctx, HashSet<string> here)
        {
            if (r.Kind != "topup" || string.IsNullOrEmpty(r.RefId)) return "issuance pays out only top-ups";
            var tx = ctx.FindTx(r.RefId);
            if (tx == null || tx.Type != TransactionType.TopUp) return $"no TopUp tx {r.RefId} on chain";
            if (!string.Equals(tx.To, r.To, StringComparison.OrdinalIgnoreCase)) return "the TopUp names another buyer";
            if (DataDecimal(tx, "dCredited") != Amount(r)) return $"the TopUp credits {DataDecimal(tx, "dCredited")} D, not {r.Amount}";
            if (ctx.TopUpUsed(r.RefId) || !here.Add(r.RefId)) return $"TopUp {r.RefId} was already credited";
            return null;
        }

        private static string? Redemption(ChainLedger.Row r, IReadOnlyList<ChainLedger.Row> window, LedgerContext ctx)
        {
            var hold = ctx.RedeemHold(r.RefId ?? "")
                       ?? window.Where(w => w.Kind == "redeem:hold" && w.RefId == r.RefId && w.From != null)
                           .Select(w => ((string From, decimal Amount)?)(w.From!, Amount(w))).FirstOrDefault();
            if (hold == null) return $"no redemption {r.RefId} is held";
            var (from, held) = hold.Value;
            var settling = window.Where(w => w.From == RedemptionHold && w.RefId == r.RefId).ToList();
            if (settling.Sum(Amount) != held) return $"redemption {r.RefId} holds {held} D, rows move {settling.Sum(Amount)}";
            if (r.Kind == "redeem:reject")
                return settling.Count == 1 && string.Equals(r.To, from, StringComparison.OrdinalIgnoreCase) ? null : "a rejected redemption goes back, whole, to who asked";
            if (r.Kind is not ("redeem:paid" or "redeem:fee")) return "a held redemption is only paid or rejected";
            if (r.Kind == "redeem:paid" && r.To != Issuance) return "a paid redemption returns its D to issuance";
            if (r.Kind == "redeem:fee" && r.To != ProtocolOps) return "the redemption fee goes to protocol ops";
            var a = r.Auth;
            var expected = $"REDEEM|{r.RefId}|{from}|{held.ToString("F10", CultureInfo.InvariantCulture)}|";
            if (a == null || a.Method != "SUPERADMIN" || !a.Body.StartsWith(expected, StringComparison.Ordinal) ||
                string.IsNullOrWhiteSpace(ctx.SuperAdminPublicKey) || !SignatureVerifier.Verify(ctx.SuperAdminPublicKey, a.Body, a.Signature))
                return "paying a redemption needs Super Admin's signature over it";
            if (SystemPq.Check("Super Admin", SystemPq.SuperAdminDsa, a.Body, a.PqSignature, RowTime(r)) is { } pq)
                return "paying a redemption: " + pq;
            return null;
        }

        private static string? Overdraft(IReadOnlyList<ChainLedger.Row> rows, List<ChainLedger.Row> live, LedgerContext ctx)
        {
            if (ctx.BalancesBefore == null) return null;
            var after = new Dictionary<string, decimal>(ctx.BalancesBefore, StringComparer.Ordinal);
            foreach (var r in rows)
            {
                var a = Amount(r);
                if (!string.IsNullOrEmpty(r.From)) after[r.From] = after.GetValueOrDefault(r.From) - a;
                if (!string.IsNullOrEmpty(r.To)) after[r.To] = after.GetValueOrDefault(r.To) + a;
            }
            foreach (var acct in live.Where(r => !string.IsNullOrEmpty(r.From) && r.From != Issuance).Select(r => r.From!).Distinct())
                if (after.GetValueOrDefault(acct) < 0)
                    return $"{acct} would end at {after[acct]} D (spends more than it has)";
            return null;
        }

        private static long RowTime(ChainLedger.Row r) =>
            DateTimeOffset.TryParse(r.At, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var t) ? t.ToUnixTimeSeconds() : long.MaxValue;

        private static decimal Amount(ChainLedger.Row r) =>
            decimal.TryParse(r.Amount, NumberStyles.Number, CultureInfo.InvariantCulture, out var d) ? d : 0m;

        private static decimal? DataDecimal(Transaction tx, string key)
        {
            if (tx.Data == null || !tx.Data.TryGetValue(key, out var v) || v == null) return null;
            var s = v is JsonElement e ? (e.ValueKind == JsonValueKind.String ? e.GetString() : e.GetRawText()) : Convert.ToString(v, CultureInfo.InvariantCulture);
            return decimal.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out var d) ? decimal.Round(d, 10) : null;
        }
    }
}

namespace Deltanium.Blocker.Services.Ledger
{
    public static class LedgerContexts
    {
        /// <summary>The context for window <paramref name="seq"/> from this node's chain, its mempool and earlier txs of the block.</summary>
        public static LedgerContext From(ChainLedger applied, IReadOnlyList<Block> chain, IEnumerable<Transaction> mempool,
            IEnumerable<Transaction> earlierInBlock, long seq, string? superAdminPublicKey)
        {
            var pending = earlierInBlock.Concat(mempool).ToList();
            var before = applied.Before(seq, pending);
            var txs = new Dictionary<string, Transaction>(StringComparer.Ordinal);
            foreach (var t in chain.SelectMany(b => b.Transactions).Concat(pending)) txs.TryAdd(t.Id, t);
            var creators = new HashSet<string>(chain.Select(b => b.CreatorPublicKey), StringComparer.OrdinalIgnoreCase);
            return new LedgerContext
            {
                BalancesBefore = before.AppliedSeq == seq - 1 ? before.Balances : null,
                FindTx = id => txs.TryGetValue(id, out var t) ? t : null,
                IsBlockCreator = creators.Contains,
                TopUpUsed = before.TopUpUsed,
                RedeemHold = before.RedeemHold,
                SuperAdminPublicKey = superAdminPublicKey
            };
        }
    }
}
