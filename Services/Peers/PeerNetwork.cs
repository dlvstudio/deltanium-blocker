using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using Deltanium.Blocker.Core;
using Deltanium.Blocker.Services.Utils;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Deltanium.Blocker.Services.Peers
{
    /// <summary>A peer Blocker: its key and the base URL to reach it (HTTPS, or a stand-in URL sent over DLTP/TCP).</summary>
    public sealed record PeerInfo(string PublicKey, string Endpoint);

    /// <summary>The other Blockers: the active ones Central lists (refreshed every 2 minutes) plus any PEERS given by hand.</summary>
    public class PeerDirectory
    {
        private readonly NodeConfig _config;
        private readonly HttpClient _http;
        private readonly ILogger<PeerDirectory>? _log;
        private readonly List<string> _extra;
        private List<PeerInfo> _peers = new();
        private HashSet<string> _activeKeys = new(StringComparer.OrdinalIgnoreCase);
        private DateTime _fetchedAt = DateTime.MinValue;
        private readonly SemaphoreSlim _gate = new(1, 1);

        public PeerDirectory(NodeConfig config, HttpClient? http = null, ILogger<PeerDirectory>? log = null, IEnumerable<string>? extraEndpoints = null)
        {
            _config = config;
            _http = http ?? new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
            _log = log;
            _extra = (extraEndpoints ?? (Environment.GetEnvironmentVariable("PEERS") ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries))
                .Select(e => e.Trim().TrimEnd('/')).Where(e => e.StartsWith("http", StringComparison.OrdinalIgnoreCase)).ToList();
        }

        /// <summary>For tests and followers: set the list directly.</summary>
        public void Set(IEnumerable<PeerInfo> peers)
        {
            _peers = peers.ToList();
            _activeKeys = new HashSet<string>(_peers.Select(p => p.PublicKey), StringComparer.OrdinalIgnoreCase);
            _fetchedAt = DateTime.UtcNow;
        }

        public async Task RefreshAsync(bool force = false)
        {
            if (!force && DateTime.UtcNow - _fetchedAt < TimeSpan.FromMinutes(2)) return;
            await _gate.WaitAsync();
            try
            {
                if (!force && DateTime.UtcNow - _fetchedAt < TimeSpan.FromMinutes(2)) return;
                var url = $"{_config.CentralEndpoint.ToString().TrimEnd('/')}/api/blockcreatornode/list";
                var list = await _http.GetFromJsonAsync<List<JsonElement>>(url) ?? new();
                var peers = new List<PeerInfo>();
                foreach (var n in list)
                {
                    if (n.TryGetProperty("isActive", out var a) && a.ValueKind == JsonValueKind.False) continue;
                    var pk = n.TryGetProperty("publicKey", out var k) ? k.GetString() ?? "" : "";
                    var https = n.TryGetProperty("endpoint", out var e) ? e.GetString() : null;
                    var tcp = n.TryGetProperty("tcpEndpoint", out var t) ? t.GetString() : null;
                    // HTTPS when the peer has it, else its tcps:// endpoint over DLTP (the node proves its key).
                    var ep = Deltanium.Blocker.Dltp.DltpAddress.Of(https, tcp, pk);
                    if (pk.Length > 0) peers.Add(new PeerInfo(pk, ep));
                }
                Set(peers);
            }
            catch (Exception ex)
            {
                _log?.LogWarning("Peer list from Central unavailable: {Error}", ex.Message);
            }
            finally { _gate.Release(); }
        }

        /// <summary>Was this key an active Blocker in Central's latest list?</summary>
        public bool IsActiveBlocker(string publicKey) => _activeKeys.Contains(publicKey.Trim());

        /// <summary>HTTPS endpoints to talk to, without this node's own.</summary>
        public IReadOnlyList<string> Endpoints() =>
            _peers.Where(p => !string.Equals(p.PublicKey, _config.NodePublicKey, StringComparison.OrdinalIgnoreCase))
                .Select(p => p.Endpoint).Where(e => e.StartsWith("http", StringComparison.OrdinalIgnoreCase))
                .Concat(_extra).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    public enum PeerBlockVerdict { Accepted, Known, Gap, Fork, Invalid }

    /// <summary>
    /// Takes a block another Blocker made and adds it to this chain only after checking it as fully as its own:
    /// it extends this chain's tip, its creator is an active Blocker that signed it, Central granted that creator the
    /// slot (signature over the slot carried in the block), the header (merkle root, id, ledger state root) is right,
    /// no tx is already in the chain, and every tx passes the same rules as at submission (incl. the owner's signature
    /// on every debit in LedgerRows). Blocks older than the strict date were made before peers synced and may lack the
    /// slot and stored payloads; only what they carry is checked.
    /// </summary>
    public class PeerBlockAcceptor
    {
        private readonly NodeConfig _config;
        private readonly NodeState _state;
        private readonly TransactionPool _pool;
        private readonly BlockValidator _validator;
        private readonly TransactionValidationService _txRules;
        private readonly PeerDirectory _peers;
        private readonly ILogger<PeerBlockAcceptor>? _log;

        public DateTime StrictSince { get; set; } =
            DateTime.TryParse(Environment.GetEnvironmentVariable("PEER_STRICT_SINCE") ?? "2026-12-01T00:00:00Z",
                System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out var d)
                ? d : new DateTime(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc);

        /// <summary>How far a block's time may lie outside its slot (clock skew between nodes).</summary>
        public const long SlotSkewSeconds = 120;

        public PeerBlockAcceptor(NodeConfig config, NodeState state, TransactionPool pool, BlockValidator validator,
            TransactionValidationService txRules, PeerDirectory peers, ILogger<PeerBlockAcceptor>? log = null)
        {
            _config = config;
            _state = state;
            _pool = pool;
            _validator = validator;
            _txRules = txRules;
            _peers = peers;
            _log = log;
        }

        public async Task<(PeerBlockVerdict Verdict, string Reason)> TryAcceptAsync(Block block)
        {
            await _peers.RefreshAsync();
            PeerBlockVerdict verdict = PeerBlockVerdict.Invalid;
            var reason = "";
            var ok = _state.TryAppend(block, () =>
            {
                (verdict, reason) = Check(block);
                return verdict == PeerBlockVerdict.Accepted;
            });
            if (ok)
            {
                var ids = block.Transactions.Select(t => t.Id).ToList();
                _pool.Remove(ids);
                foreach (var id in ids) _pool.DropDeferred(id);
                _log?.LogInformation("[PEER] Accepted block {Id} height={Height} from {Creator}", block.Id, block.Height, Short(block.CreatorPublicKey));
            }
            else if (verdict is PeerBlockVerdict.Invalid or PeerBlockVerdict.Fork)
                _log?.LogWarning("[PEER] Block {Id} height={Height} {Verdict}: {Reason}", block.Id, block.Height, verdict, reason);
            return (verdict, reason);
        }

        /// <summary>Runs under the chain's append lock.</summary>
        private (PeerBlockVerdict, string) Check(Block b)
        {
            var chain = _state.Chain;
            // Every Blocker starts from the same placeholder genesis ("genesis", no txs); a node with no chain yet takes it.
            if (b.Height == 0 && _state.Height < 0)
                return b.Id == "genesis" && b.Transactions.Count == 0
                    ? (PeerBlockVerdict.Accepted, "")
                    : (PeerBlockVerdict.Invalid, "not the placeholder genesis");
            if (b.Height <= _state.Height)
            {
                var mine = chain.FirstOrDefault(x => x.Height == b.Height);
                return mine != null && mine.Id == b.Id
                    ? (PeerBlockVerdict.Known, "already in the chain")
                    : (PeerBlockVerdict.Fork, $"height {b.Height} is already {mine?.Id} here");
            }
            if (b.Height > _state.Height + 1) return (PeerBlockVerdict.Gap, $"this chain is at {_state.Height}");
            if (b.Height > 0 && b.PreviousId != _state.LatestBlockId)
                return (PeerBlockVerdict.Fork, $"previous {b.PreviousId} is not this chain's tip {_state.LatestBlockId}");

            var strict = DateTimeOffset.FromUnixTimeSeconds(Math.Max(0, b.Timestamp)).UtcDateTime >= StrictSince;
            if (strict || b.CreatorSignature.Length > 0)
            {
                if (string.IsNullOrWhiteSpace(b.CreatorSignature)) return (PeerBlockVerdict.Invalid, "block not signed by its creator");
            }
            if (strict && !_peers.IsActiveBlocker(b.CreatorPublicKey))
                return (PeerBlockVerdict.Invalid, "creator is not an active Blocker");
            if (b.SlotNonce.Length > 0 || strict)
            {
                var central = string.IsNullOrWhiteSpace(_config.CentralApiPublicKey) ? b.CentralApiPublicKey : _config.CentralApiPublicKey;
                if (b.SlotNonce.Length == 0 || string.IsNullOrWhiteSpace(central) ||
                    !SignatureVerifier.Verify(central, Block.SlotMessage(b), b.CentralAuthorizationSignature))
                    return (PeerBlockVerdict.Invalid, "Central did not grant this slot to the creator");
                if (b.Timestamp < b.SlotIssuedAt - SlotSkewSeconds || b.Timestamp > b.SlotExpiresAt + SlotSkewSeconds)
                    return (PeerBlockVerdict.Invalid, "block time is outside its slot");
            }
            if (!_validator.Validate(b, _state, out var reason)) return (PeerBlockVerdict.Invalid, reason);

            var seen = new HashSet<string>(chain.SelectMany(x => x.Transactions).Select(t => t.Id), StringComparer.Ordinal);
            for (var i = 0; i < b.Transactions.Count; i++)
            {
                var tx = b.Transactions[i];
                if (!seen.Add(tx.Id)) return (PeerBlockVerdict.Invalid, $"tx {tx.Id} is already in the chain");
                if (!_txRules.RevalidateInBlock(tx, StrictSince, out var err, b.Transactions.Take(i).ToList()))
                    return (PeerBlockVerdict.Invalid, $"tx {tx.Id}: {err}");
            }
            return (PeerBlockVerdict.Accepted, "");
        }

        private static string Short(string k) => k.Length > 12 ? k[..12] + "…" : k;
    }

    /// <summary>
    /// Keeps Blockers on one chain: a new block is pushed to every peer right away, and every 10 s each peer's tip is
    /// read and any blocks this node lacks are fetched and accepted in order (startup catch-up and missed pushes).
    /// PEER_SYNC=off turns it off.
    /// </summary>
    public class PeerSyncService : BackgroundService
    {
        public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
        {
            Converters = { new JsonStringEnumConverter() }
        };

        private readonly PeerDirectory _peers;
        private readonly PeerBlockAcceptor _acceptor;
        private readonly NodeState _state;
        private readonly HttpClient _http;
        private readonly ILogger<PeerSyncService>? _log;
        public TimeSpan Interval { get; init; } = TimeSpan.FromSeconds(10);
        public const int Page = 50;

        public PeerSyncService(PeerDirectory peers, PeerBlockAcceptor acceptor, NodeState state, HttpClient? http = null,
            ILogger<PeerSyncService>? log = null)
        {
            _peers = peers;
            _acceptor = acceptor;
            _state = state;
            _http = http ?? new HttpClient(new Deltanium.Blocker.Dltp.DltpRoutingHandler()) { Timeout = TimeSpan.FromSeconds(30) };
            _log = log;
        }

        /// <summary>Push a block this node just added to every peer (does not wait for them).</summary>
        public void Announce(Block block)
        {
            _ = Task.Run(async () =>
            {
                await _peers.RefreshAsync();
                await Task.WhenAll(_peers.Endpoints().Select(async ep =>
                {
                    try
                    {
                        var r = await _http.PostAsJsonAsync($"{ep}/api/chain/blocks", block, Json);
                        if (!r.IsSuccessStatusCode)
                            _log?.LogInformation("[PEER] {Peer} answered {Status} to block {Height}", ep, (int)r.StatusCode, block.Height);
                    }
                    catch (Exception ex) { _log?.LogInformation("[PEER] {Peer} unreachable for block {Height}: {Error}", ep, block.Height, ex.Message); }
                }));
            });
        }

        /// <summary>Fetch and accept every block <paramref name="endpoint"/> has beyond this chain's tip. Returns how many.</summary>
        public async Task<int> CatchUpFromAsync(string endpoint, CancellationToken ct = default)
        {
            var added = 0;
            var tip = await _http.GetFromJsonAsync<ChainTip>($"{endpoint}/api/chain/tip", Json, ct);
            while (tip != null && tip.Height > _state.Height && !ct.IsCancellationRequested)
            {
                var from = _state.Height + 1;
                var blocks = await _http.GetFromJsonAsync<List<Block>>($"{endpoint}/api/chain/blocks?from={from}&limit={Page}", Json, ct) ?? new();
                if (blocks.Count == 0) break;
                foreach (var b in blocks.OrderBy(b => b.Height))
                {
                    var (v, reason) = await _acceptor.TryAcceptAsync(b);
                    if (v == PeerBlockVerdict.Accepted) { added++; continue; }
                    if (v == PeerBlockVerdict.Known) continue;
                    _log?.LogWarning("[PEER] Stopped catching up from {Peer} at height {Height}: {Verdict} {Reason}", endpoint, b.Height, v, reason);
                    return added;
                }
            }
            return added;
        }

        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            if (string.Equals(Environment.GetEnvironmentVariable("PEER_SYNC"), "off", StringComparison.OrdinalIgnoreCase)) return;
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    await _peers.RefreshAsync();
                    foreach (var ep in _peers.Endpoints())
                    {
                        try
                        {
                            var n = await CatchUpFromAsync(ep, stoppingToken);
                            if (n > 0) _log?.LogInformation("[PEER] Caught up {Count} block(s) from {Peer}, height {Height}", n, ep, _state.Height);
                        }
                        catch (Exception ex) when (ex is not OperationCanceledException)
                        {
                            _log?.LogDebug("[PEER] {Peer}: {Error}", ep, ex.Message);
                        }
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _log?.LogWarning("[PEER] Sync round failed: {Error}", ex.Message);
                }
                try { await Task.Delay(Interval, stoppingToken); } catch (OperationCanceledException) { break; }
            }
        }
    }

    public sealed record ChainTip(long Height, string Id);
}
