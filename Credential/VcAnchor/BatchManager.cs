using Newtonsoft.Json;

namespace Pila.CredentialSdk.DidComm.Credential.VcAnchor;

public sealed record StoredBatch
{
    [JsonProperty("issuer_did")] public string IssuerDid { get; init; } = "";
    [JsonProperty("external_tree_id")] public string ExternalTreeId { get; init; } = "";
    [JsonProperty("root")] public string Root { get; init; } = "";
    [JsonProperty("leaf_count")] public int LeafCount { get; init; }
    [JsonProperty("hash_scheme")] public string HashScheme { get; init; } = "";
    [JsonProperty("leaves_digest")] public string LeavesDigest { get; init; } = "";
    [JsonProperty("ordered_vc_hashes")] public IReadOnlyList<string> OrderedVcHashes { get; init; } = [];
    [JsonProperty("tx_hash")] public string? TxHash { get; init; }

    /// <summary>Local lifecycle: "created" from the SDK, then whatever the store writes.</summary>
    [JsonProperty("status")] public string Status { get; init; } = "";

    [JsonProperty("anchored_at_unix", DefaultValueHandling = DefaultValueHandling.Ignore)]
    public long AnchoredAtUnix { get; init; }
    [JsonProperty("created_at_unix")] public long CreatedAtUnix { get; init; }
    [JsonProperty("last_modified_unix")] public long LastModifiedUnix { get; init; }

    public bool ShouldSerializeTxHash() => !string.IsNullOrEmpty(TxHash);
}

/// <summary>Persistence you implement. The times and status "anchored" are the store's to set.</summary>
public interface IBatchStore
{
    /// <summary>
    /// Insert. The same content again succeeds; the same key with other content (see
    /// <see cref="AnchorBatches.SameBatchContent"/>) throws <see cref="BatchConflictException"/>.
    /// </summary>
    Task SaveBatchAsync(StoredBatch batch, CancellationToken ct = default);

    /// <summary>Throws <see cref="BatchNotFoundException"/> (null is treated the same).</summary>
    Task<StoredBatch?> GetBatchAsync(string issuerDid, string externalTreeId, CancellationToken ct = default);

    Task MarkAnchoredAsync(string issuerDid, string externalTreeId, string txHash, CancellationToken ct = default);
}

public sealed class BatchNotFoundException(string message = "vcanchor: batch not found")
    : InvalidOperationException(message);

public sealed class BatchConflictException(string message = "vcanchor: batch already exists with different content")
    : InvalidOperationException(message);

public sealed class BatchManager(IBatchStore store)
{
    private readonly IBatchStore _store = store ?? throw new InvalidOperationException("store is required");

    public async Task<Batch> CreateBatchAsync(BatchInput input, CancellationToken ct = default)
    {
        var batch = AnchorBatches.BuildBatch(input);
        await _store.SaveBatchAsync(new StoredBatch
        {
            IssuerDid = batch.IssuerDid,
            ExternalTreeId = batch.ExternalTreeId,
            Root = batch.Root,
            LeafCount = batch.LeafCount,
            HashScheme = batch.HashScheme,
            LeavesDigest = batch.LeavesDigest,
            OrderedVcHashes = batch.Leaves.Select(l => DidV2.Hex.ToHex(l)).ToArray(),
            Status = "created",
        }, ct).ConfigureAwait(false);
        return batch;
    }

    /// <summary>Call only with a tx hash the anchoring service confirmed; its format is not checked.</summary>
    public async Task MarkAnchoredAsync(
        string issuerDid, string externalTreeId, string txHash, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(txHash)) throw new InvalidOperationException("tx hash is required");
        // Read first: a batch the store does not have must not be marked.
        var stored = await GetAsync(issuerDid, externalTreeId, ct).ConfigureAwait(false);
        await _store.MarkAnchoredAsync(stored.IssuerDid, stored.ExternalTreeId, txHash, ct).ConfigureAwait(false);
    }

    public async Task<Receipt> GenerateReceiptAsync(
        string issuerDid, string externalTreeId, string vcHash, CancellationToken ct = default)
    {
        var stored = await GetAsync(issuerDid, externalTreeId, ct).ConfigureAwait(false);
        if (string.IsNullOrEmpty(stored.TxHash))
        {
            throw new InvalidOperationException($"batch {externalTreeId} is not anchored");
        }
        return Rebuild(stored).Receipt(vcHash, stored.TxHash);
    }

    public async Task ValidateStoredBatchAsync(
        string issuerDid, string externalTreeId, CancellationToken ct = default) =>
        Rebuild(await GetAsync(issuerDid, externalTreeId, ct).ConfigureAwait(false));

    private async Task<StoredBatch> GetAsync(string issuerDid, string externalTreeId, CancellationToken ct) =>
        await _store.GetBatchAsync(issuerDid, externalTreeId, ct).ConfigureAwait(false) ?? throw new BatchNotFoundException(
            $"vcanchor: store returned no batch for {issuerDid}/{externalTreeId}: vcanchor: batch not found");

    // Rebuilds from the stored hash list, catching a store that dropped, reordered or rewrote leaves.
    private static Batch Rebuild(StoredBatch stored)
    {
        var batch = AnchorBatches.BuildBatch(new BatchInput
        {
            IssuerDid = stored.IssuerDid,
            ExternalTreeId = stored.ExternalTreeId,
            VcHashes = stored.OrderedVcHashes,
        });
        Match("root", batch.Root, stored.Root);
        Match("leaf_count", batch.LeafCount, stored.LeafCount);
        Match("hash_scheme", batch.HashScheme, stored.HashScheme);
        Match("leaves_digest", batch.LeavesDigest, stored.LeavesDigest);
        return batch;
    }

    private static void Match<T>(string field, T got, T want)
    {
        if (!EqualityComparer<T>.Default.Equals(got, want))
        {
            throw new InvalidOperationException($"stored batch {field} mismatch: got {got} want {want}");
        }
    }
}
