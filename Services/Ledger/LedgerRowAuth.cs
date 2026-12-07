using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Deltanium.Blocker.Services.Ledger
{
    /// <summary>
    /// The request a user signed to move their own D (method, path, timestamp, body and the signature over
    /// <c>METHOD + PATH + TIMESTAMP + sha256hex(BODY)</c>, network-scoped). Central attaches it to every LedgerRows row
    /// that takes D out of a user's account; it is not part of the row's Merkle leaf.
    /// </summary>
    public sealed record RowAuth(
        [property: JsonPropertyName("method")] string Method,
        [property: JsonPropertyName("path")] string Path,
        [property: JsonPropertyName("timestamp")] string Timestamp,
        [property: JsonPropertyName("body")] string Body,
        [property: JsonPropertyName("signature")] string Signature,
        [property: JsonPropertyName("pqSignature")] string? PqSignature = null);

    /// <summary>
    /// Every debit of a user's D must carry that user's own signature, and the signed request must name exactly what
    /// was taken. Central's signature on LedgerRows only says "Central booked this"; this says "the owner agreed to it".
    ///
    /// A user account is any account that is not a system account (<c>treasury:</c>, <c>pool:</c>, <c>escrow:</c>,
    /// the issuance account). <c>bond:&lt;pk&gt;</c> belongs to <c>pk</c>. All rows of one signed request are checked
    /// together (a fee is split over several rows):
    /// <list type="bullet">
    /// <item><c>POST /api/wallet/transfer</c> {toPublicKey, amount}: one <c>transfer</c> row to toPublicKey of amount.</item>
    /// <item><c>POST /api/tip</c> {toPublicKey, amount}: <c>fee:creator</c> rows adding up to amount, one to toPublicKey.</item>
    /// <item><c>POST /api/subscription/subscribe</c> {creatorPublicKey, amount}: <c>fee:creator</c> rows adding up to amount, one to the creator.</item>
    /// <item><c>POST /api/storedfile/pay</c> {placements[].contract}: per contract (refId = contractId): <c>fee:storage</c>
    /// rows adding up to the contract's totalFee, one to its Store; the contract names the payer as appPublicKey.</item>
    /// <item><c>POST /api/tx/submit</c> {id, fee}: <c>fee:tx</c> rows with refId = id adding up to at most fee.</item>
    /// <item><c>POST /api/wallet/redeem</c> {amount}: one <c>redeem:hold</c> row of amount.</item>
    /// <item><c>POST /api/wallet/bond/deposit</c> {amount}: one <c>bond:deposit</c> row to bond:&lt;payer&gt; of amount.</item>
    /// <item><c>POST /api/wallet/bond/withdraw</c> {amount}: one <c>bond:withdraw</c> row from bond:&lt;pk&gt; to pk of amount.</item>
    /// </list>
    /// Anything else that takes a user's D (bandwidth billed by a Store's count, auto-renewals, slashing) has no
    /// signature and is refused. Rows booked before <c>since</c> are exempt (published history).
    /// </summary>
    public static class LedgerRowAuth
    {
        public const string IssuanceAccount = "deltanium-treasury";

        /// <summary>Whose signature a debit from <paramref name="account"/> needs; null for system accounts.</summary>
        public static string? Owner(string? account)
        {
            if (string.IsNullOrEmpty(account)) return null;
            if (account.StartsWith("bond:", StringComparison.Ordinal)) return account["bond:".Length..];
            if (account.StartsWith("treasury:", StringComparison.Ordinal) || account.StartsWith("pool:", StringComparison.Ordinal) ||
                account.StartsWith("escrow:", StringComparison.Ordinal) || account == IssuanceAccount) return null;
            return account;
        }

        public static bool Exempt(ChainLedger.Row r, DateTime? since) =>
            since != null && DateTime.TryParse(r.At, CultureInfo.InvariantCulture,
                DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var at) && at < since.Value;

        /// <summary>
        /// Checks every user debit in <paramref name="rows"/>. <paramref name="used"/> says whether a signature already
        /// paid for rows in an earlier window (a replay). Returns null when all is well, else the first problem.
        /// </summary>
        public static string? Check(IReadOnlyList<ChainLedger.Row> rows, DateTime? since, Func<string, bool>? used = null,
            Func<string, DsaBinding?>? dsaBinding = null, DateTime? pqRequiredSince = null)
        {
            var debits = rows.Where(r => Owner(r.From) != null && !Exempt(r, since) && Amount(r) > 0).ToList();
            foreach (var r in debits)
                if (r.Auth == null || string.IsNullOrEmpty(r.Auth.Signature))
                    return $"row {r.Id} ({r.Kind}) takes {r.Amount} D from {Short(r.From)} without the owner's signature";

            foreach (var g in debits.GroupBy(r => (Owner(r.From)!, r.Auth!.Signature)))
            {
                var owner = g.Key.Item1;
                var a = g.First().Auth!;
                if (g.Any(r => r.Auth != a && (r.Auth!.Body != a.Body || r.Auth.Path != a.Path || r.Auth.Timestamp != a.Timestamp)))
                    return $"rows signed with one signature carry different requests ({g.First().Id})";
                var message = BalanceCheckService.SignedMessage(a.Method, a.Path, a.Timestamp, a.Body);
                if (!SignatureVerifier.Verify(owner, message, a.Signature))
                    return $"row {g.First().Id}: the signature is not {Short(owner)}'s over the carried request";
                if (dsaBinding != null && PqBinding.Check(dsaBinding(owner), message, a.Timestamp, a.PqSignature,
                        PqBinding.DsaInRequest(a.Path, a.Body), pqRequiredSince) is { } pqErr)
                    return $"row {g.First().Id}: {pqErr}";
                if (used != null && used(a.Signature))
                    return $"row {g.First().Id}: this signature already paid for earlier rows (replay)";
                var err = Matches(owner, a, g.ToList());
                if (err != null) return $"row {g.First().Id} ({g.First().Kind}): {err}";
            }
            return null;
        }

        private static string? Matches(string owner, RowAuth a, List<ChainLedger.Row> rows)
        {
            if (!string.Equals(a.Method, "POST", StringComparison.Ordinal)) return "the signed request is not a POST";
            JsonElement b;
            try { b = JsonDocument.Parse(a.Body).RootElement.Clone(); }
            catch (JsonException) { return "the signed body is not JSON"; }
            if (b.ValueKind != JsonValueKind.Object) return "the signed body is not an object";
            var path = a.Path.Split('?')[0];
            var total = rows.Sum(Amount);
            bool Kinds(params string[] k) => rows.All(r => k.Contains(r.Kind));

            switch (path)
            {
                case "/api/wallet/transfer":
                    if (!Kinds("transfer") || rows.Count != 1) return "a transfer is one transfer row";
                    if (!SameKey(rows[0].To, Str(b, "toPublicKey"))) return "the recipient differs from the signed one";
                    return Dec(b, "amount") == total ? null : $"took {total} D, signed {Str(b, "amount")}";
                case "/api/tip":
                    if (!Kinds("fee:creator")) return "a tip books fee:creator rows";
                    if (!rows.Any(r => SameKey(r.To, Str(b, "toPublicKey")))) return "no row pays the signed recipient";
                    return Dec(b, "amount") == total ? null : $"took {total} D, signed {Str(b, "amount")}";
                case "/api/subscription/subscribe":
                    if (!Kinds("fee:creator")) return "a subscription books fee:creator rows";
                    if (!rows.Any(r => SameKey(r.To, Str(b, "creatorPublicKey")))) return "no row pays the signed creator";
                    return Dec(b, "amount") is { } s && s == total ? null : $"took {total} D, signed {Str(b, "amount") ?? "no amount"}";
                case "/api/storedfile/pay":
                    return StoragePay(owner, b, rows);
                case "/api/tx/submit" when string.Equals(Str(b, "type"), "KeyRotation", StringComparison.OrdinalIgnoreCase):
                {
                    // The old key's D goes to its successor, in one row, with the rotation request (rotation is free).
                    var next = b.TryGetProperty("data", out var d) && d.ValueKind == JsonValueKind.Object ? Str(d, "successor") : null;
                    if (!Kinds("rotate") || rows.Count != 1) return "a key rotation is one rotate row";
                    return SameKey(rows[0].To, next) ? null : "the rotate row does not pay the signed successor";
                }
                case "/api/tx/submit":
                    if (!Kinds("fee:tx")) return "a tx submission books fee:tx rows";
                    if (rows.Any(r => r.RefId != Str(b, "id"))) return "the fee is not for the signed tx";
                    return Dec(b, "fee") is { } f && total <= f ? null : $"took {total} D, signed a fee of {Str(b, "fee") ?? "nothing"}";
                case "/api/wallet/redeem":
                    if (!Kinds("redeem:hold") || rows.Count != 1) return "a redemption is one redeem:hold row";
                    return Dec(b, "amount") == total ? null : $"took {total} D, signed {Str(b, "amount")}";
                case "/api/wallet/bond/deposit":
                    if (!Kinds("bond:deposit") || rows.Count != 1 || rows[0].To != "bond:" + owner) return "a deposit is one row into the owner's bond";
                    return Dec(b, "amount") == total ? null : $"took {total} D, signed {Str(b, "amount")}";
                case "/api/wallet/bond/withdraw":
                    if (!Kinds("bond:withdraw") || rows.Count != 1 || !SameKey(rows[0].To, owner)) return "a withdrawal is one row back to the owner";
                    return Dec(b, "amount") == total ? null : $"took {total} D, signed {Str(b, "amount")}";
                default:
                    return $"{path} does not authorise taking D";
            }
        }

        private static string? StoragePay(string owner, JsonElement b, List<ChainLedger.Row> rows)
        {
            if (!rows.All(r => r.Kind == "fee:storage")) return "a storage payment books fee:storage rows";
            if (!b.TryGetProperty("placements", out var ps) || ps.ValueKind != JsonValueKind.Array) return "the signed body has no placements";
            var contracts = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            foreach (var p in ps.EnumerateArray())
                if (p.TryGetProperty("contract", out var c) && c.TryGetProperty("content", out var content) &&
                    Str(content, "contractId") is { } id)
                    contracts[id] = content;
            foreach (var g in rows.GroupBy(r => r.RefId ?? ""))
            {
                if (!contracts.TryGetValue(g.Key, out var content)) return $"contract {g.Key} is not among the signed placements";
                if (!SameKey(Str(content, "appPublicKey"), owner)) return $"contract {g.Key} is not the payer's";
                if (!g.Any(r => SameKey(r.To, Str(content, "storageNodePublicKey")))) return $"no row pays the Store of contract {g.Key}";
                var sum = g.Sum(Amount);
                if (Dec(content, "totalFee") != sum) return $"took {sum} D for contract {g.Key}, signed {Str(content, "totalFee")}";
            }
            return null;
        }

        private static decimal Amount(ChainLedger.Row r) =>
            decimal.TryParse(r.Amount, NumberStyles.Number, CultureInfo.InvariantCulture, out var d) ? d : 0m;

        private static string? Str(JsonElement e, string name)
        {
            foreach (var p in e.EnumerateObject())
                if (string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase))
                    return p.Value.ValueKind switch
                    {
                        JsonValueKind.String => p.Value.GetString(),
                        JsonValueKind.Number => p.Value.GetRawText(),
                        _ => null
                    };
            return null;
        }

        private static decimal? Dec(JsonElement e, string name) =>
            Str(e, name) is { } s && decimal.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out var d)
                ? decimal.Round(d, 10, MidpointRounding.AwayFromZero) : null;

        private static bool SameKey(string? a, string? b) =>
            !string.IsNullOrEmpty(a) && !string.IsNullOrEmpty(b) && string.Equals(a.Trim(), b.Trim(), StringComparison.OrdinalIgnoreCase);

        private static string Short(string? k) => string.IsNullOrEmpty(k) ? "?" : k.Length > 12 ? k[..12] + "…" : k;
    }
}
