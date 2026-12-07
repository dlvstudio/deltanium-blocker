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
        string Message = "", string Timestamp = "", string? PqSignature = null, KeyRotationContent? Rotation = null)
    {
        public long SignedAt => long.TryParse(Timestamp, NumberStyles.Integer, CultureInfo.InvariantCulture, out var t) ? t : 0;
    }

    /// <summary>A KeyRotation's successor and its consent: ECDSA and ML-DSA signatures over
    /// <see cref="SocialTx.RotationStatement"/>.</summary>
    public sealed record KeyRotationContent(string Successor, string SuccessorSignature, string SuccessorPqSignature);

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

        public static bool IsSocial(TransactionType t) =>
            t is TransactionType.Follow or TransactionType.Unfollow or TransactionType.ProfileUpdate or TransactionType.KeyRotation;

        /// <summary>What the successor of a KeyRotation signs (ECDSA and ML-DSA, network-scoped): it agrees to take over
        /// [from]'s account. Keys are compressed lowercase hex.</summary>
        public static string RotationStatement(string from, string successor) =>
            "deltanium/rotate v1\n" + Canon(from) + "\n" + Canon(successor);

        /// <summary>A public key as compressed lowercase hex (as given when it does not parse).</summary>
        public static string Canon(string? pk)
        {
            try { return new PubKey((pk ?? "").Trim()).Compress().ToHex(); }
            catch { return Key(pk); }
        }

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
            else if (type == TransactionType.KeyRotation)
            {
                var d = O(b, "data");
                if (d == null) { error = "a KeyRotation needs data.successor, data.successorSignature and data.successorPqSignature"; return false; }
                var (next, nextSig, nextPq) = (S(d.Value, "successor").Trim(), S(d.Value, "successorSignature").Trim(), S(d.Value, "successorPqSignature").Trim());
                if (!IsPublicKey(next)) { error = "successor must be a public key"; return false; }
                if (SameKey(next, from)) { error = "a key cannot rotate to itself"; return false; }
                if (nextPq.Length == 0) { error = "the successor's ML-DSA signature (successorPqSignature) is missing"; return false; }
                // The successor agrees (its ML-DSA signature is checked against its bound key, see SocialIndex.RotationError).
                if (!SignatureVerifier.Verify(next, RotationStatement(from, next), nextSig))
                { error = "successorSignature is not the successor's signature over the rotation statement"; return false; }
                content = new SocialContent(type, Key(from), Key(next), null, message, ts, pqSignature,
                    new KeyRotationContent(Key(next), nextSig, nextPq));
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
        /// <summary>KeyRotations: old key → (successor, signed time, height); and successor → old key.</summary>
        public sealed record RotationEntry(string From, string Successor, long At, long Height, string TxId);
        private readonly Dictionary<string, RotationEntry> _rotatedTo = new(StringComparer.Ordinal);
        private readonly Dictionary<string, RotationEntry> _rotatedFrom = new(StringComparer.Ordinal);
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
                // A key that rotated away signs nothing after its rotation (validation refuses it; replay skips it too).
                if (RotationOf(c!.From) is { } gone && c.SignedAt > gone.At) continue;
                switch (c.Type)
                {
                    case TransactionType.KeyRotation:
                        if (RotationError(c) != null) break;
                        Rotate(c, block.Height, tx.Id);
                        break;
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
                    {
                        // Following a key that rotated away follows its successor.
                        var target = Resolve(c.Target!);
                        if (target == c.From) break;
                        Edge(_followers, target)[c.From] = new FollowEntry(c.From, block.Height, tx.Timestamp);
                        Edge(_following, c.From)[target] = new FollowEntry(target, block.Height, tx.Timestamp);
                        break;
                    }
                    case TransactionType.Unfollow:
                    {
                        var target = Resolve(c.Target!);
                        Edge(_followers, target).Remove(c.From);
                        Edge(_following, c.From).Remove(target);
                        break;
                    }
                }
            }
            ProcessedHeight = Math.Max(ProcessedHeight, block.Height);
        }

        /// <summary>The rotation [pk] made (it is retired), or null. Keys are looked up as given, compressed or not.</summary>
        public RotationEntry? RotationOf(string pk) => Lookup(_rotatedTo, pk);

        /// <summary>The rotation that made [pk] a successor, or null.</summary>
        public RotationEntry? RotationInto(string pk) => Lookup(_rotatedFrom, pk);

        private static RotationEntry? Lookup(Dictionary<string, RotationEntry> map, string pk)
        {
            if (map.TryGetValue(SocialTx.Key(pk), out var r)) return r;
            try
            {
                var k = new PubKey(pk.Trim());
                return map.TryGetValue(k.Compress().ToHex(), out r) || map.TryGetValue(k.Decompress().ToHex(), out r) ? r : null;
            }
            catch { return null; }
        }

        /// <summary>The key that holds [pk]'s account now: [pk], or the end of its chain of rotations.</summary>
        public string Resolve(string pk)
        {
            var k = SocialTx.Key(pk);
            for (var i = 0; i < 64 && RotationOf(k) is { } r; i++) k = r.Successor;
            return k;
        }

        /// <summary>
        /// Null when [c] (a KeyRotation, already read by <see cref="SocialTx.TryRead"/>) may happen now, else why not:
        /// the old key has bound its ML-DSA key and has not rotated before; the successor has bound its own ML-DSA key by
        /// the rotation's signed time, consents with it, and neither rotated nor took over another key.
        /// </summary>
        public string? RotationError(SocialContent c)
        {
            if (c.Rotation is not { } r) return "not a KeyRotation";
            var at = c.SignedAt;
            var own = Binding(c.From);
            if (own == null || own.BoundAt > at) return "a key rotates only after it bound its ML-DSA key (its ML-DSA signature authorises the rotation)";
            if (RotationOf(c.From) != null) return "this key already rotated to another key";
            if (RotationInto(r.Successor) != null) return "the successor already took over another key";
            if (RotationOf(r.Successor) != null) return "the successor itself rotated away";
            var next = Binding(r.Successor);
            if (next == null || next.BoundAt > at) return "the successor must bind its ML-DSA key before the rotation";
            if (!PqSignature.Verify(next.Dsa, SocialTx.RotationStatement(c.From, r.Successor), r.SuccessorPqSignature))
                return "successorPqSignature is not the successor's ML-DSA signature over the rotation statement";
            return null;
        }

        /// <summary>The successor takes over: profile fields it has not set, followers and follows; the old key is retired.</summary>
        private void Rotate(SocialContent c, long height, string txId)
        {
            var (from, next) = (c.From, c.Rotation!.Successor);
            var e = new RotationEntry(from, next, c.SignedAt, height, txId);
            _rotatedTo[from] = e;
            _rotatedFrom[next] = e;
            if (_profiles.TryGetValue(from, out var old))
            {
                var mine = _profiles.TryGetValue(next, out var n) ? n : null;
                var p = mine?.Profile ?? new SocialProfile(null, null, null, null);
                p = p with
                {
                    Name = p.Name ?? old.Profile.Name, Bio = p.Bio ?? old.Profile.Bio,
                    Avatar = p.Avatar ?? old.Profile.Avatar, BirthDate = p.BirthDate ?? old.Profile.BirthDate
                };
                _profiles[next] = mine != null ? mine with { Profile = p } : new ProfileEntry(next, p, height, txId, c.SignedAt, height);
            }
            foreach (var f in Followers(from).ToList())
            {
                Edge(_following, f.PublicKey).Remove(from);
                if (f.PublicKey == next) continue;
                Edge(_followers, next)[f.PublicKey] = f;
                Edge(_following, f.PublicKey)[next] = new FollowEntry(next, f.Height, f.Timestamp);
            }
            foreach (var t in Following(from).ToList())
            {
                Edge(_followers, t.PublicKey).Remove(from);
                if (t.PublicKey == next) continue;
                Edge(_following, next)[t.PublicKey] = t;
                Edge(_followers, t.PublicKey)[next] = new FollowEntry(next, t.Height, t.Timestamp);
            }
            _followers.Remove(from);
            _following.Remove(from);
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
            if (e?.Profile.Dsa is not { } dsa) return null;
            return RotationOf(pk) is { } r ? new DsaBinding(dsa, e.DsaBoundAt, r.At, r.Successor) : new DsaBinding(dsa, e.DsaBoundAt);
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
