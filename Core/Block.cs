using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace Deltanium.Blocker.Core
{
    public record Block
    {
        public string Id { get; init; } = string.Empty;
        public string PreviousId { get; init; } = string.Empty;
        public long Height { get; init; }
        public long Timestamp { get; init; } = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        public List<Transaction> Transactions { get; init; } = new();
        public string MerkleRoot { get; init; } = string.Empty;
        public string CreatorPublicKey { get; init; } = string.Empty;
        public string CentralAuthorizationSignature { get; init; } = string.Empty;
        public string CentralApiPublicKey { get; init; } = string.Empty;
        public string CreatorSignature { get; init; } = string.Empty;

        /// <summary>
        /// The quantum-safe halves (SystemPq), none of them in the block id: Central's ML-DSA signature over
        /// <see cref="SlotPqMessage"/>, the creator's ML-DSA-87 public key (base64) and its ML-DSA signature over
        /// <see cref="Id"/>. Empty on blocks made before SystemPq.RequiredSince.
        /// </summary>
        public string CentralAuthorizationPqSignature { get; init; } = string.Empty;
        public string CreatorDsa { get; init; } = string.Empty;
        public string CreatorPqSignature { get; init; } = string.Empty;
        /// <summary>Block format / node version that created this block (e.g. "1.0.0").</summary>
        public string Version { get; init; } = "1.0.0";

        /// <summary>TOKENOMICS_V2 §11: Central wallet ledger anchor committed by this block (0/empty = none).</summary>
        public long LedgerAnchorSeq { get; init; }
        public string LedgerRoot { get; init; } = string.Empty;
        public string BalancesRoot { get; init; } = string.Empty;

        /// <summary>Balances replayed from the chain's LedgerRows after this block: last anchor window applied and the
        /// Merkle root of every non-zero balance (empty on blocks made before the chain ledger).</summary>
        public long StateSeq { get; init; }
        public string StateRoot { get; init; } = string.Empty;

        /// <summary>
        /// The block slot Central granted for this block (issued/expires/nonce). With <see cref="CentralAuthorizationSignature"/>
        /// any Blocker can check Central really gave the creator this slot. Empty on blocks made before peers synced.
        /// </summary>
        public long SlotIssuedAt { get; init; }
        public long SlotExpiresAt { get; init; }
        public string SlotNonce { get; init; } = string.Empty;
        /// <summary>
        /// Central's slot names the block it extends (height and previous id): one slot per height, so two Block
        /// Creators can no longer both hold a valid slot for the same place in the chain. False on older blocks.
        /// </summary>
        public bool SlotBound { get; init; }

        /// <summary>The string Central signed for this block's slot (same as Central's BlockSlotSignString).</summary>
        public static string SlotMessage(Block b)
        {
            var s = $"BLOCK_SLOT|{b.CreatorPublicKey}|{b.SlotIssuedAt}|{b.SlotExpiresAt}|{b.SlotNonce}|True";
            if (!string.IsNullOrEmpty(b.LedgerRoot))
                s += $"|{b.LedgerAnchorSeq}|{b.LedgerRoot}|{b.BalancesRoot}";
            if (b.SlotBound)
                s += SlotParent(b.Height, b.PreviousId);
            return s;
        }

        /// <summary>What Central's ML-DSA slot signature covers: the slot, and the hash of the creator's ML-DSA key, so a
        /// creator's ML-DSA key is the one Central knows for it (forging the creator's ECDSA key alone gets nothing).</summary>
        public static string SlotPqMessage(Block b) => SlotPqMessage(SlotMessage(b), b.CreatorDsa);

        public static string SlotPqMessage(string slotMessage, string? creatorDsa) =>
            slotMessage + "|dsa:" + Services.SystemPq.Hash(creatorDsa);

        /// <summary>The part of a bound slot's signed string that names where the block goes.</summary>
        public static string SlotParent(long height, string previousId) => $"|at:{height}:{previousId}";

        /// <summary>Preimage of the block id. Anchor fields are appended only when present (pre-anchor blocks keep their ids).</summary>
        public static string IdPayload(Block b)
        {
            var s = $"{b.PreviousId}:{b.Height}:{b.Timestamp}:{b.MerkleRoot}:{b.CreatorPublicKey}";
            if (!string.IsNullOrEmpty(b.LedgerRoot))
                s += $":{b.LedgerAnchorSeq}:{b.LedgerRoot}:{b.BalancesRoot}";
            if (!string.IsNullOrEmpty(b.StateRoot))
                s += $":state:{b.StateSeq}:{b.StateRoot}";
            if (!string.IsNullOrEmpty(b.SlotNonce))
                s += $":slot:{b.SlotIssuedAt}:{b.SlotExpiresAt}:{b.SlotNonce}:{b.CentralAuthorizationSignature}";
            if (b.SlotBound)
                s += ":bound";
            return s;
        }

        public static string CalculateMerkleRoot(IEnumerable<Transaction> txs)
        {
            var hashes = txs.Select(tx => Hash(tx.Id)).ToList();
            if (!hashes.Any()) return string.Empty;
            while (hashes.Count > 1)
            {
                var next = new List<string>();
                for (int i = 0; i < hashes.Count; i += 2)
                {
                    if (i + 1 < hashes.Count)
                        next.Add(Hash(hashes[i] + hashes[i + 1]));
                    else
                        next.Add(hashes[i]);
                }
                hashes = next;
            }
            return hashes[0];
        }

        public static string Hash(string input)
        {
            using var sha = SHA256.Create();
            var bytes = sha.ComputeHash(Encoding.UTF8.GetBytes(input));
            return Convert.ToHexString(bytes).ToLowerInvariant();
        }
    }
}












