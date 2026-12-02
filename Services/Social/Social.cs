using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using Deltanium.Blocker.Core;
using Deltanium.Blocker.Services.Ledger;
using NBitcoin;
using Block = Deltanium.Blocker.Core.Block;
using Transaction = Deltanium.Blocker.Core.Transaction;

namespace Deltanium.Blocker.Services.Social
{
    /// <summary>A key's public profile, as it last set it on chain.</summary>
    public sealed record SocialProfile(string? Name, string? Bio, string? Avatar, string? BirthDate);

    /// <summary>What a Follow, Unfollow or ProfileUpdate tx says, read from the user's own signed request.</summary>
    public sealed record SocialContent(TransactionType Type, string From, string? Target, SocialProfile? Profile);

    /// <summary>
    /// Profiles and follows live on chain, not at Central. Each is the user's own signed request to Central's
    /// POST /api/tx/submit (Central charges the tx fee and forwards it), carried in data.auth like value moves:
    /// the Blocker checks the key signed exactly this request, and takes the content from the signed body only.
    /// </summary>
    public static class SocialTx
    {
        public const string SubmitPath = "/api/tx/submit";
        public const int MaxName = 64, MaxBio = 500, MaxAvatar = 200;

        public static bool IsSocial(TransactionType t) => t is TransactionType.Follow or TransactionType.Unfollow or TransactionType.ProfileUpdate;

        public static string Key(string? pk) => (pk ?? "").Trim().ToLowerInvariant();

        public static bool TryRead(string txId, TransactionType type, string from, JsonElement data, string signPayload,
            string signature, out SocialContent? content, out string error)
        {
            content = null;
            if (!IsSocial(type)) { error = $"{type} is not a social tx"; return false; }
            if (data.ValueKind != JsonValueKind.Object || !data.TryGetProperty("auth", out var auth) || auth.ValueKind != JsonValueKind.Object)
            { error = "missing data.auth (the user's signed request)"; return false; }
            string A(string n) => auth.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
            var (method, path, ts, body) = (A("method"), A("path"), A("timestamp"), A("body"));
            if (method != "POST" || path != SubmitPath) { error = $"signed request is {method} {path}, not POST {SubmitPath}"; return false; }
            var message = BalanceCheckService.SignedMessage(method, path, ts, body);
            if (signPayload != message) { error = "signPayload is not the signed request"; return false; }
            if (!SignatureVerifier.Verify(from, message, signature)) { error = "the key did not sign this request"; return false; }

            JsonElement b;
            try { b = JsonDocument.Parse(body).RootElement; }
            catch (JsonException) { error = "signed body is not JSON"; return false; }
            if (b.ValueKind != JsonValueKind.Object) { error = "signed body is not an object"; return false; }
            string S(JsonElement o, string n)
            {
                foreach (var p in o.EnumerateObject())
                    if (string.Equals(p.Name, n, StringComparison.OrdinalIgnoreCase))
                        return p.Value.ValueKind == JsonValueKind.String ? p.Value.GetString() ?? "" : p.Value.ValueKind == JsonValueKind.Null ? "" : p.Value.GetRawText();
                return "";
            }
            JsonElement? O(JsonElement o, string n)
            {
                foreach (var p in o.EnumerateObject())
                    if (string.Equals(p.Name, n, StringComparison.OrdinalIgnoreCase) && p.Value.ValueKind == JsonValueKind.Object) return p.Value;
                return null;
            }
            if (S(b, "id") != txId) { error = "the signed request names another tx id"; return false; }
            if (!Enum.TryParse<TransactionType>(S(b, "type"), true, out var signedType) || signedType != type)
            { error = $"the signed request is a {S(b, "type")}, not a {type}"; return false; }
            if (!SameKey(S(b, "from"), from)) { error = "the signed request is from another key"; return false; }

            if (type == TransactionType.ProfileUpdate)
            {
                var d = O(b, "data");
                var p = d is { } dd ? O(dd, "profile") : null;
                if (p == null) { error = "a ProfileUpdate needs data.profile"; return false; }
                var prof = new SocialProfile(Opt(S(p.Value, "name")), Opt(S(p.Value, "bio")), Opt(S(p.Value, "avatar")), Opt(S(p.Value, "birthDate")));
                if (prof.Name?.Length > MaxName) { error = $"name is longer than {MaxName}"; return false; }
                if (prof.Bio?.Length > MaxBio) { error = $"bio is longer than {MaxBio}"; return false; }
                if (prof.Avatar?.Length > MaxAvatar) { error = $"avatar is longer than {MaxAvatar}"; return false; }
                if (prof.BirthDate != null && !DateTime.TryParseExact(prof.BirthDate, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
                { error = "birthDate must be yyyy-MM-dd"; return false; }
                content = new SocialContent(type, Key(from), null, prof);
            }
            else
            {
                var to = S(b, "to").Trim();
                if (!IsPublicKey(to)) { error = "to must be a public key"; return false; }
                if (SameKey(to, from)) { error = "a key cannot follow itself"; return false; }
                content = new SocialContent(type, Key(from), Key(to), null);
            }
            error = "";
            return true;
        }

        public static bool TryRead(Transaction tx, out SocialContent? content, out string error) =>
            TryRead(tx.Id, tx.Type, tx.From, JsonSerializer.SerializeToElement(tx.Data ?? new Dictionary<string, object>()),
                tx.SignPayload ?? "", tx.Signature, out content, out error);

        private static string? Opt(string s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();

        private static bool IsPublicKey(string s)
        {
            try { _ = new PubKey(s); return true; } catch { return false; }
        }

        private static bool SameKey(string a, string b)
        {
            if (string.Equals(a.Trim(), b.Trim(), StringComparison.OrdinalIgnoreCase)) return true;
            try { return new PubKey(a.Trim()) == new PubKey(b.Trim()); } catch { return false; }
        }
    }

    /// <summary>Profiles and the follow graph, replayed from the chain (every Blocker has the same).</summary>
    public sealed class SocialIndex
    {
        public sealed record ProfileEntry(string PublicKey, SocialProfile Profile, long Height, string TxId, long Timestamp, long FirstHeight);
        public sealed record FollowEntry(string PublicKey, long Height, long Timestamp);

        private readonly Dictionary<string, ProfileEntry> _profiles = new(StringComparer.Ordinal);
        private readonly Dictionary<string, Dictionary<string, FollowEntry>> _followers = new(StringComparer.Ordinal);
        private readonly Dictionary<string, Dictionary<string, FollowEntry>> _following = new(StringComparer.Ordinal);
        public long ProcessedHeight { get; private set; } = -1;

        public void Sync(IReadOnlyList<Block> chain)
        {
            foreach (var b in chain.Where(b => b.Height > ProcessedHeight).OrderBy(b => b.Height)) Apply(b);
        }

        public void Apply(Block block)
        {
            foreach (var tx in block.Transactions.Where(t => SocialTx.IsSocial(t.Type)))
            {
                // Older Follow/Unfollow txs from before this format are not readable and are skipped.
                if (!SocialTx.TryRead(tx, out var c, out _)) continue;
                switch (c!.Type)
                {
                    case TransactionType.ProfileUpdate:
                        var first = _profiles.TryGetValue(c.From, out var prev) ? prev.FirstHeight : block.Height;
                        _profiles[c.From] = new ProfileEntry(c.From, c.Profile!, block.Height, tx.Id, tx.Timestamp, first);
                        break;
                    case TransactionType.Follow:
                        Edge(_followers, c.Target!)[c.From] = new FollowEntry(c.From, block.Height, tx.Timestamp);
                        Edge(_following, c.From)[c.Target!] = new FollowEntry(c.Target!, block.Height, tx.Timestamp);
                        break;
                    case TransactionType.Unfollow:
                        Edge(_followers, c.Target!).Remove(c.From);
                        Edge(_following, c.From).Remove(c.Target!);
                        break;
                }
            }
            ProcessedHeight = Math.Max(ProcessedHeight, block.Height);
        }

        private static Dictionary<string, FollowEntry> Edge(Dictionary<string, Dictionary<string, FollowEntry>> map, string key) =>
            map.TryGetValue(key, out var d) ? d : map[key] = new Dictionary<string, FollowEntry>(StringComparer.Ordinal);

        public ProfileEntry? Profile(string pk) => _profiles.TryGetValue(SocialTx.Key(pk), out var p) ? p : null;

        public IReadOnlyList<FollowEntry> Followers(string pk, long sinceTimestamp = 0) =>
            (_followers.TryGetValue(SocialTx.Key(pk), out var d) ? d.Values : Enumerable.Empty<FollowEntry>())
                .Where(f => f.Timestamp > sinceTimestamp).OrderByDescending(f => f.Height).ToList();

        public IReadOnlyList<FollowEntry> Following(string pk) =>
            (_following.TryGetValue(SocialTx.Key(pk), out var d) ? d.Values : Enumerable.Empty<FollowEntry>())
                .OrderByDescending(f => f.Height).ToList();

        public bool Follows(string follower, string target) =>
            _following.TryGetValue(SocialTx.Key(follower), out var d) && d.ContainsKey(SocialTx.Key(target));

        public int FollowerCount(string pk) => _followers.TryGetValue(SocialTx.Key(pk), out var d) ? d.Count : 0;
        public int FollowingCount(string pk) => _following.TryGetValue(SocialTx.Key(pk), out var d) ? d.Count : 0;

        /// <summary>Profiles whose name contains the query (case and Vietnamese accents ignored), or whose key starts with it.</summary>
        public IReadOnlyList<ProfileEntry> Search(string q, int limit)
        {
            var needle = Fold(q);
            if (needle.Length == 0) return Array.Empty<ProfileEntry>();
            return _profiles.Values
                .Where(p => Fold(p.Profile.Name ?? "").Contains(needle, StringComparison.Ordinal) || p.PublicKey.StartsWith(needle, StringComparison.Ordinal))
                .OrderByDescending(p => p.Height).Take(limit).ToList();
        }

        /// <summary>Newest profiles first (by when the key first set one).</summary>
        public IReadOnlyList<ProfileEntry> Recent(int limit) =>
            _profiles.Values.OrderByDescending(p => p.FirstHeight).ThenByDescending(p => p.Height).Take(limit).ToList();

        public static string Fold(string s)
        {
            var d = (s ?? "").Trim().ToLowerInvariant().Replace('đ', 'd').Normalize(System.Text.NormalizationForm.FormD);
            return new string(d.Where(ch => CharUnicodeInfo.GetUnicodeCategory(ch) != UnicodeCategory.NonSpacingMark).ToArray());
        }
    }

    public sealed class SocialIndexService
    {
        private readonly NodeState _state;
        private readonly object _gate = new();
        private readonly SocialIndex _index = new();

        public SocialIndexService(NodeState state) => _state = state;

        /// <summary>Runs a read against the index caught up with the chain.</summary>
        public T Read<T>(Func<SocialIndex, T> read)
        {
            lock (_gate)
            {
                _index.Sync(_state.Chain);
                return read(_index);
            }
        }
    }
}
