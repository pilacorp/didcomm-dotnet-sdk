using System.Numerics;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Newtonsoft.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.DidV2;
using Pila.CredentialSdk.DidComm.Credential.VcContract;

namespace Pila.CredentialSdk.DidComm.Credential.VcAnchor;

/// <summary>
/// Local Merkle batches of VC hashes and offline receipt checks (Go <c>credential/vcanchor</c>). Makes no
/// network call: the application submits <c>{root, leaf_count}</c> to the anchoring service.
/// The tree differs from the Sub-DID tree: an odd last node is paired with itself, not promoted.
/// </summary>
public static class AnchorBatches
{
    public const string HashSchemeKeccak256SortedPairsNoLeafHashV1 = "keccak256-sorted-pairs-no-leaf-hash-v1";

    /// <summary>Also the cap the anchoring service enforces on a submitted root.</summary>
    public const int MaxLeavesPerBatch = 10000;

    public static Batch BuildBatch(BatchInput input)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (string.IsNullOrEmpty(input.IssuerDid)) throw new InvalidOperationException("issuer_did is required");
        if (string.IsNullOrEmpty(input.ExternalTreeId))
        {
            throw new InvalidOperationException("external_tree_id is required");
        }
        if (input.VcHashes is not { Count: > 0 }) throw new InvalidOperationException("vc_hashes is required");
        if (input.VcHashes.Count > MaxLeavesPerBatch)
        {
            throw new InvalidOperationException(
                $"too many vc_hashes: {input.VcHashes.Count} exceeds max {MaxLeavesPerBatch} per batch");
        }

        var leaves = new byte[input.VcHashes.Count][];
        var indexByHash = new Dictionary<string, int>(leaves.Length);
        for (var i = 0; i < leaves.Length; i++)
        {
            var (normalized, raw) = Normalize(input.VcHashes[i]);
            if (!indexByHash.TryAdd(normalized, i))
            {
                throw new InvalidOperationException($"duplicate vc_hash {normalized}");
            }
            leaves[i] = raw;
        }

        var level = leaves;
        while (level.Length > 1) level = NextLevel(level);

        return new Batch
        {
            IssuerDid = input.IssuerDid,
            ExternalTreeId = input.ExternalTreeId,
            Root = Hex.ToHex(level[0]),
            LeafCount = leaves.Length,
            HashScheme = HashSchemeKeccak256SortedPairsNoLeafHashV1,
            LeavesDigest = Hex.ToHex(EthCrypto.Keccak256(leaves)),
            Leaves = leaves,
            IndexByHash = indexByHash,
        };
    }

    /// <summary>
    /// Checks a receipt against the anchored record. <paramref name="anchoredRoot"/> and
    /// <paramref name="anchoredLeafCount"/> must come from the chain or the anchoring service, never from the
    /// receipt. leaf_index, tx_hash, issuer and tree id are not verified.
    /// </summary>
    public static bool VerifyReceiptLocal(Receipt receipt, string anchoredRoot, int anchoredLeafCount)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        if (receipt.HashScheme != HashSchemeKeccak256SortedPairsNoLeafHashV1)
        {
            throw new InvalidOperationException($"unsupported hash_scheme \"{receipt.HashScheme}\"");
        }

        var (_, leaf) = Normalize(receipt.VcHash);
        var (receiptRoot, _) = Normalize(receipt.Root);
        string expectedRoot;
        byte[] root;
        try
        {
            (expectedRoot, root) = Normalize(anchoredRoot);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"invalid anchored root: {e.Message}", e);
        }
        if (receiptRoot != expectedRoot) return false;

        // The count and proof length pin the value to the bottom of the tree: without them an inner node
        // passes as a VC hash.
        if (anchoredLeafCount <= 0) throw new InvalidOperationException("anchored leaf_count is required");
        if (receipt.LeafCount != anchoredLeafCount) return false;
        var proof = receipt.Proof ?? [];
        if (proof.Count != ProofLength(anchoredLeafCount)) return false;

        var siblings = new byte[proof.Count][];
        for (var i = 0; i < siblings.Length; i++)
        {
            try
            {
                siblings[i] = Normalize(proof[i]).Raw;
            }
            catch (InvalidOperationException e)
            {
                throw new InvalidOperationException($"invalid proof[{i}]: {e.Message}", e);
            }
        }
        return CryptographicOperations.FixedTimeEquals(CredentialRegistry.FoldProof(leaf, siblings), root);
    }

    /// <summary>
    /// For <see cref="IBatchStore.SaveBatchAsync"/>: tells a retry of the same batch from a key collision.
    /// Ignores the hash list, tx hash and status.
    /// </summary>
    public static bool SameBatchContent(StoredBatch a, StoredBatch b) =>
        a.IssuerDid == b.IssuerDid && a.ExternalTreeId == b.ExternalTreeId && a.Root == b.Root &&
        a.LeafCount == b.LeafCount && a.HashScheme == b.HashScheme && a.LeavesDigest == b.LeavesDigest;

    internal static (string Hex, byte[] Raw) Normalize(string? value)
    {
        var s = (value ?? "").Trim().ToLowerInvariant();
        if (s.StartsWith("0x", StringComparison.Ordinal)) s = s[2..];
        byte[] raw;
        try
        {
            raw = Convert.FromHexString(s);
        }
        catch (FormatException e)
        {
            throw new InvalidOperationException($"invalid 32-byte hash \"{value}\": {e.Message}", e);
        }
        return raw.Length == 32
            ? ("0x" + s, raw)
            : throw new InvalidOperationException($"invalid 32-byte hash \"{value}\": got {raw.Length} bytes");
    }

    // Siblings per leaf, ceil(log2(leafCount)).
    internal static int ProofLength(int leafCount) =>
        leafCount <= 1 ? 0 : BitOperations.Log2((uint)(leafCount - 1)) + 1;

    internal static byte[][] NextLevel(byte[][] level)
    {
        var next = new byte[(level.Length + 1) / 2][];
        for (var i = 0; i < next.Length; i++)
        {
            var left = level[2 * i];
            next[i] = CredentialRegistry.HashPair(left, 2 * i + 1 < level.Length ? level[2 * i + 1] : left);
        }
        return next;
    }
}

public sealed class BatchInput
{
    /// <summary>Not validated as a DID.</summary>
    public string IssuerDid { get; init; } = "";
    public string ExternalTreeId { get; init; } = "";
    /// <summary>32-byte hex strings; order is the leaf order.</summary>
    public IReadOnlyList<string> VcHashes { get; init; } = [];
}

/// <summary>
/// A built tree. The leaves are not serialised, so a batch restored from JSON cannot cut receipts; rebuild it
/// from the ordered hashes.
/// </summary>
public sealed class Batch
{
    [JsonProperty("issuer_did")] public string IssuerDid { get; init; } = "";
    [JsonProperty("external_tree_id")] public string ExternalTreeId { get; init; } = "";
    [JsonProperty("root")] public string Root { get; init; } = "";
    [JsonProperty("leaf_count")] public int LeafCount { get; init; }
    [JsonProperty("hash_scheme")] public string HashScheme { get; init; } = "";
    [JsonProperty("leaves_digest")] public string LeavesDigest { get; init; } = "";

    internal byte[][] Leaves { get; init; } = [];
    internal Dictionary<string, int> IndexByHash { get; init; } = [];

    /// <summary>The inclusion proof for one hash. <paramref name="txHash"/> is copied unchecked.</summary>
    public Receipt Receipt(string vcHash, string txHash = "")
    {
        var (normalized, _) = AnchorBatches.Normalize(vcHash);
        if (!IndexByHash.TryGetValue(normalized, out var leafIndex))
        {
            throw new InvalidOperationException($"vc_hash {normalized} is not in batch");
        }

        var proof = new List<string>();
        var index = leafIndex;
        for (var level = Leaves; level.Length > 1; level = AnchorBatches.NextLevel(level), index /= 2)
        {
            var sibling = (index ^ 1) < level.Length ? index ^ 1 : index;
            proof.Add(Hex.ToHex(level[sibling]));
        }

        return new Receipt
        {
            IssuerDid = IssuerDid,
            ExternalTreeId = ExternalTreeId,
            VcHash = normalized,
            LeafIndex = leafIndex,
            LeafCount = LeafCount,
            Root = Root,
            Proof = proof,
            TxHash = txHash,
            HashScheme = HashScheme,
        };
    }
}

public sealed record Receipt
{
    [JsonProperty("issuer_did")] public string IssuerDid { get; init; } = "";
    [JsonProperty("external_tree_id")] public string ExternalTreeId { get; init; } = "";
    [JsonProperty("vc_hash")] public string VcHash { get; init; } = "";
    [JsonProperty("leaf_index")] public int LeafIndex { get; init; }
    [JsonProperty("leaf_count")] public int LeafCount { get; init; }
    [JsonProperty("root")] public string Root { get; init; } = "";
    [JsonProperty("proof")] public IReadOnlyList<string> Proof { get; init; } = [];
    [JsonProperty("tx_hash")] public string? TxHash { get; init; }
    [JsonProperty("hash_scheme")] public string HashScheme { get; init; } = "";

    public bool ShouldSerializeTxHash() => !string.IsNullOrEmpty(TxHash);

    private static readonly GoShape Shape = GoShape.Struct(
        ("issuer_did", GoShape.String), ("external_tree_id", GoShape.String), ("vc_hash", GoShape.String),
        ("leaf_index", GoShape.Int), ("leaf_count", GoShape.Int), ("root", GoShape.String),
        ("proof", GoShape.List(GoShape.String)), ("tx_hash", GoShape.String), ("hash_scheme", GoShape.String));

    /// <summary>
    /// A receipt as Go's <c>json.Unmarshal</c> reads it: member names in any case, the last of a repeated member wins,
    /// null leaves a field as it was, unknown members are skipped, and "5", 5.0 or 1e2 for a count is refused (Newtonsoft
    /// coerces those). Throws <see cref="JsonException"/> where Go fails. A count or index beyond Int32 is also refused:
    /// Go's int is 64 bits, this one 32.
    /// </summary>
    public static Receipt FromJson(string json)
    {
        var node = Shape.Decode(json) as JsonObject;
        string Text(string name) => (string?)node?[name] ?? "";
        int Number(string name) => (node?[name]?.GetValue<long>() ?? 0) is var n && n is >= int.MinValue and <= int.MaxValue
            ? (int)n
            : throw new System.Text.Json.JsonException($"{name} does not fit an int");
        return new Receipt
        {
            IssuerDid = Text("issuer_did"),
            ExternalTreeId = Text("external_tree_id"),
            VcHash = Text("vc_hash"),
            LeafIndex = Number("leaf_index"),
            LeafCount = Number("leaf_count"),
            Root = Text("root"),
            Proof = node?["proof"] is JsonArray proof ? proof.Select(p => (string?)p ?? "").ToList() : [],
            TxHash = Text("tx_hash"),
            HashScheme = Text("hash_scheme"),
        };
    }
}
