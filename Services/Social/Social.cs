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
    /// <summary>A key's public profile, as it last set it on chain. [Kem] is the key's ML-KEM-1024 encapsulation key
    /// (base64, 1568 bytes; ML-KEM-768 keys of 1184 bytes from before 2026-12-03 stay valid): senders use it with the secp256k1 key to wrap content keys so that a quantum computer
    /// cannot unwrap them later. Once set it stays until a later ProfileUpdate names another one.
    /// [Dsa] is the key's ML-DSA-87 public key (base64, 2592 bytes): once bound, the key's requests need its ML-DSA
    /// signature as well as its ECDSA one (<see cref="PqBinding"/>). It is bound once and cannot change.</summary>
    public sealed record SocialProfile(string? Name, string? Bio, string? Avatar, string? BirthDate, string? Kem = null, string? Dsa = null);

    /// <summary>What a Follow, Unfollow or ProfileUpdate tx says, read from the user's own signed request; [Message],
    /// [Timestamp] and [PqSignature] are that request (for the ML-DSA check).</summary>
    public sealed record SocialContent(TransactionType Type, string From, string? Target, SocialProfile? Profile,
        string Message = "", string Timestamp = "", string? PqSignature = null);

    /// <summary>
    /// Profiles and follows live on chain, not at Central. Each is the user's own signed request to Central's
    /// POST /api/tx/submit (Central charges the tx fee and forwards it), carried in data.auth like value moves:
    /// the Blocker checks the key signed exactly this request, and takes the content from the signed body only.
    /// </summary>
    public static class SocialTx
    {
        public const string SubmitPath = "/api/tx/submit";
        public const int MaxName = 64, MaxBio = 500, MaxAvatar = 200;

        /// <summary>ML-KEM encapsulation key sizes (FIPS 203): k × 384 bytes of t̂ plus the 32-byte seed ρ.
        /// The App publishes ML-KEM-1024 (k = 4); ML-KEM-768 (k = 3) keys published before 2026-12-03 stay valid.</summary>
        public const int Kem768PublicKeyBytes = 1184, Kem1024PublicKeyBytes = 1568;

        /// <summary>Null when [kem] is a well-formed ML-KEM-1024 (or ML-KEM-768) encapsulation key in base64, else why
        /// not. Checks the length and the FIPS 203 §7.2 modulus check (every 12-bit coefficient of t̂ is below q = 3329).</summary>
        public static string? CheckKem(string kem)
        {
            byte[] ek;
            try { ek = Convert.FromBase64String(kem); } catch (FormatException) { return "kem is not base64"; }
            if (ek.Length != Kem1024PublicKeyBytes && ek.Length != Kem768PublicKeyBytes)
                return $"kem must be {Kem1024PublicKeyBytes} bytes (ML-KEM-1024) or {Kem768PublicKeyBytes} (ML-KEM-768), not {ek.Length}";
            for (var i = 0; i < ek.Length - 32; i += 3)
            {
                var c0 = ek[i] | ((ek[i + 1] & 0x0F) << 8);
                var c1 = (ek[i + 1] >> 4) | (ek[i + 2] << 4);
                if (c0 >= 3329 || c1 >= 3329) return "kem is not a valid ML-KEM key (coefficient not below q)";
            }
            return null;
        }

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
            var pqSignature = A("pqSignature") is { Length: > 0 } pq ? pq : null;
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
                var prof = new SocialProfile(Opt(S(p.Value, "name")), Opt(S(p.Value, "bio")), Opt(S(p.Value, "avatar")), Opt(S(p.Value, "birthDate")), Opt(S(p.Value, "kem")),
                    Opt(S(p.Value, "dsa")));
                if (prof.Name?.Length > MaxName) { error = $"name is longer than {MaxName}"; return false; }
                if (prof.Bio?.Length > MaxBio) { error = $"bio is longer than {MaxBio}"; return false; }
                if (prof.Avatar?.Length > MaxAvatar) { error = $"avatar is longer than {MaxAvatar}"; return false; }
                if (prof.BirthDate != null && !DateTime.TryParseExact(prof.BirthDate, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
                { error = "birthDate must be yyyy-MM-dd"; return false; }
                if (prof.Kem != null && CheckKem(prof.Kem) is { } kemError) { error = kemError; return false; }
                if (prof.Dsa != null)
                {
                    if (PqSignature.CheckPublicKey(prof.Dsa) is { } dsaError) { error = dsaError; return false; }
                    // Proof of possession: the request that names the ML-DSA key is signed with it.
                    if (!PqSignature.Verify(prof.Dsa, message, pqSignature))
                    { error = "the request that sets dsa must carry an ML-DSA signature by that key (auth.pqSignature)"; return false; }
                }
                content = new SocialContent(type, Key(from), null, prof, message, ts, pqSignature);
            }
            else
            {
                var to = S(b, "to").Trim();
                if (!IsPublicKey(to)) { error = "to must be a public key"; return false; }
                if (SameKey(to, from)) { error = "a key cannot follow itself"; return false; }
                content = new SocialContent(type, Key(from), Key(to), null, message, ts, pqSignature);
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
        /// <summary>[DsaBoundAt]: the signed timestamp of the request that first bound [Profile.Dsa] (0 when none).</summary>
        public sealed record ProfileEntry(string PublicKey, SocialProfile Profile, long Height, string TxId, long Timestamp, long FirstHeight,
            long DsaBoundAt = 0);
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
                        // The ML-KEM key stays until a later update names another one, so editing a name does not drop it.
                        var profile = c.Profile!.Kem == null && prev?.Profile.Kem != null ? c.Profile with { Kem = prev.Profile.Kem } : c.Profile!;
                        // The ML-DSA key is bound once: later updates keep it, whatever they name.
                        var boundAt = prev?.DsaBoundAt ?? 0;
                        if (prev?.Profile.Dsa != null) profile = profile with { Dsa = prev.Profile.Dsa };
                        else if (profile.Dsa != null)
                            boundAt = long.TryParse(c.Timestamp, NumberStyles.Integer, CultureInfo.InvariantCulture, out var at) ? at : tx.Timestamp;
                        _profiles[c.From] = new ProfileEntry(c.From, profile, block.Height, tx.Id, tx.Timestamp, first, boundAt);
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

        /// <summary>The ML-DSA key bound to [pk] and when, or null. Keys are looked up compressed or not.</summary>
        public DsaBinding? Binding(string pk)
        {
            var e = Profile(pk);
            if (e == null)
                try { e = Profile(new PubKey(pk.Trim()).Compress().ToHex()) ?? Profile(new PubKey(pk.Trim()).Decompress().ToHex()); }
                catch { e = null; }
            return e?.Profile.Dsa is { } dsa ? new DsaBinding(dsa, e.DsaBoundAt) : null;
        }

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
