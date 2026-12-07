using Microsoft.Extensions.Logging;
using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Deltanium.Blocker.Core;
using NBitcoin;
using CoreBlock = Deltanium.Blocker.Core.Block;

namespace Deltanium.Blocker.Services
{
    public class BlockBuilder
    {
        private readonly NodeConfig _config;
        private readonly TransactionPool _pool;
        private readonly NodeState _state;
        private readonly ILogger<BlockBuilder> _logger;

        private readonly Ledger.ChainLedgerService? _ledger;

        public BlockBuilder(NodeConfig config, TransactionPool pool, NodeState state, ILogger<BlockBuilder> logger,
            Ledger.ChainLedgerService? ledger = null) : this(config, pool, state, logger)
        {
            _ledger = ledger;
        }

        public BlockBuilder(NodeConfig config, TransactionPool pool, NodeState state, ILogger<BlockBuilder> logger)
        {
            _config = config;
            _pool = pool;
            _state = state;
            _logger = logger;
        }

        public CoreBlock BuildBlock(CentralAuthorization auth)
        {
            var txs = _pool.Snapshot()
                .OrderByDescending(t => t.Fee)
                .ThenBy(t => t.Timestamp)
                .Take(100) // simple cap
                .ToList();

            var previous = _state.LatestBlockId;
            var height = _state.Height + 1;
            var merkle = CoreBlock.CalculateMerkleRoot(txs);

            var block = new CoreBlock
            {
                PreviousId = previous,
                Height = height,
                Timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                Transactions = txs,
                MerkleRoot = merkle,
                CreatorPublicKey = _config.NodePublicKey,
                CentralAuthorizationSignature = auth.Signature,
                CentralAuthorizationPqSignature = auth.PqSignature ?? string.Empty,
                CreatorDsa = SystemPq.PublicKey(_config.NodePrivateKey),
                CentralApiPublicKey = !string.IsNullOrWhiteSpace(auth.CentralPublicKey) ? auth.CentralPublicKey : (_config.CentralApiPublicKey ?? string.Empty),
                Version = string.IsNullOrWhiteSpace(_config.BlockVersion) ? "1.0.0" : _config.BlockVersion.Trim(),
                LedgerAnchorSeq = auth.LedgerAnchorSeq,
                LedgerRoot = auth.LedgerRoot ?? string.Empty,
                BalancesRoot = auth.BalancesRoot ?? string.Empty,
                SlotIssuedAt = auth.IssuedAt,
                SlotExpiresAt = auth.ExpiresAt,
                SlotNonce = auth.Nonce ?? string.Empty,
                SlotBound = auth.Bound
            };

            if (_ledger != null)
            {
                // The header commits the balances replayed from the chain's LedgerRows, this block included.
                var (stateSeq, stateRoot) = _ledger.Preview(block);
                block = block with { StateSeq = stateSeq, StateRoot = stateRoot };
            }

            var blockId = CoreBlock.Hash(CoreBlock.IdPayload(block));
            block = block with
            {
                Id = blockId,
                CreatorSignature = Sign(blockId),
                CreatorPqSignature = SystemPq.Sign(_config.NodePrivateKey, blockId)
            };

            _logger.LogInformation($"Built block {block.Id} at height {block.Height} with {block.Transactions.Count} transactions.");

            return block;
        }

        private string Sign(string payload)
        {
            try
            {
                var key = new Key(Convert.FromHexString(_config.NodePrivateKey));
                using var sha256 = SHA256.Create();
                var hashBytes = sha256.ComputeHash(Encoding.UTF8.GetBytes(NetworkScope.Scope(payload)));
                var sig = key.Sign(new uint256(hashBytes));
                var der = sig.ToDER();
                return Convert.ToBase64String(der);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to sign block payload.");
                throw;
            }
        }
    }

    public record CentralAuthorization(
        string Signature,
        string CentralPublicKey,
        long LedgerAnchorSeq = 0,
        string? LedgerRoot = null,
        string? BalancesRoot = null,
        long IssuedAt = 0,
        long ExpiresAt = 0,
        string? Nonce = null,
        long SlotHeight = 0,
        string? PreviousId = null,
        string? PqSignature = null)
    {
        /// <summary>The slot names the block it is for (height and previous id).</summary>
        public bool Bound => !string.IsNullOrEmpty(PreviousId);
    }
}












