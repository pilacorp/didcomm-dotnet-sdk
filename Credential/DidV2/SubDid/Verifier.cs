using System.Numerics;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.DidV2.DidContract;

namespace Pila.CredentialSdk.DidComm.Credential.DidV2.SubDid;

/// <summary>The answer of GET /api/v3/sub-did/{did}/proof.</summary>
public sealed class ProofResponse
{
    private static readonly JsonSerializerOptions Options = new() { PropertyNameCaseInsensitive = true, MaxDepth = 10000 }; // Go's limit

    [JsonPropertyName("did")] public string Did { get; set; } = "";
    [JsonPropertyName("root_did")] public string RootDid { get; set; } = "";
    [JsonPropertyName("tree_index")] public string TreeIndex { get; set; } = "";
    [JsonPropertyName("chains")] public List<ChainProof> Chains { get; set; } = [];

    public static ProofResponse Parse(string json) => JsonSerializer.Deserialize<ProofResponse>(json, Options) ?? new ProofResponse();
}

/// <summary>The proof of the Sub-DID's leaf in the last root one chain anchored.</summary>
public sealed class ChainProof
{
    [JsonPropertyName("chain")] public string Chain { get; set; } = "";
    [JsonPropertyName("tx_hash")] public string TxHash { get; set; } = "";
    [JsonPropertyName("root")] public string Root { get; set; } = "";
    [JsonPropertyName("path")] public List<string> Path { get; set; } = [];
    [JsonPropertyName("status")] public string Status { get; set; } = "";
}

/// <summary>A chain the verifier trusts. The registry is never taken from a proof response.</summary>
public sealed class VerifierChain
{
    public string Code { get; set; } = "";
    public long EvmChainId { get; set; }
    public string DidRegistry { get; set; } = "";
    public IChainClient? Client { get; set; }
}

public sealed class VerifyRequest
{
    public string SubDid { get; set; } = "";
    /// <summary>Needed for an activated leaf; without it only a revoked one can be proven.</summary>
    public DidDocument? Document { get; set; }
    public ProofResponse? Proof { get; set; }
    public string Chain { get; set; } = "";
}

public enum SubDidStatus { Invalid, Active, Revoked }

/// <summary>Reason and TxHash are "" when they do not apply.</summary>
public sealed record VerifyResult(SubDidStatus Status, string Reason, string Chain, string TxHash);

public static class SubDidReasons
{
    public const string ResponseMismatch = "response_mismatch";
    public const string IdMismatch = "id_mismatch";
    public const string ConsentInvalid = "consent_invalid";
    public const string NoAnchor = "no_anchor";
    public const string RootMismatch = "root_mismatch";
    public const string WriterRevoked = "writer_revoked";
    public const string ProofMismatch = "proof_mismatch";
}

/// <summary>The proof has no entry for the chain; no chain was read.</summary>
public sealed class NotAnchoredException(string chain)
    : InvalidOperationException($"subdid: the chain has not anchored this Sub-DID yet: chain {chain}");

public sealed class DocumentRequiredException() : InvalidOperationException("subdid: an activated Sub-DID needs its document");

/// <summary>The chain could not be read: no verdict either way.</summary>
public class ChainUnavailableException(string detail, Exception? inner = null)
    : InvalidOperationException("subdid: the chain could not be read: " + detail, inner);

public sealed class ChainMismatchException(string detail) : ChainUnavailableException("node reports another chain id: " + detail);

/// <summary>Checks one proof response against one configured chain. Safe for concurrent use.</summary>
public sealed class SubDidVerifier
{
    private static readonly Regex Hash32 = new(@"\A0x[0-9a-f]{64}\z", RegexOptions.Compiled);
    private readonly Dictionary<string, (long ChainId, string Registry, IChainClient Client)> _chains = new(StringComparer.Ordinal);

    /// <summary>Makes no network call.</summary>
    public SubDidVerifier(params VerifierChain[] chains)
    {
        if (chains.Length == 0) throw new InvalidOperationException("subdid: a verifier needs at least one chain");
        foreach (var c in chains)
        {
            if (string.IsNullOrEmpty(c.Code)) throw new InvalidOperationException("subdid: chain code is empty");
            if (c.EvmChainId <= 0) throw new InvalidOperationException($"subdid: chain {c.Code}: EVM chain id must be positive");
            if (!Hex.IsAddress(c.DidRegistry) || Hex.Normalize(c.DidRegistry).All(ch => ch == '0'))
            {
                throw new InvalidOperationException($"subdid: chain {c.Code}: DID registry address is zero");
            }
            if (c.Client == null) throw new InvalidOperationException($"subdid: chain {c.Code}: client is nil");
            if (!_chains.TryAdd(c.Code, (c.EvmChainId, Hex.ToAddress(c.DidRegistry), c.Client)))
            {
                throw new InvalidOperationException($"subdid: chain {c.Code} is configured twice");
            }
        }
    }

    /// <summary>
    /// Active, Revoked or Invalid with a reason. A chain that cannot be read throws, it is never Invalid.
    /// A proof fetched before a revoke still verifies: fetch a fresh one.
    /// </summary>
    public VerifyResult VerifySubDid(VerifyRequest req) => VerifySubDid(req, default);

    /// <summary>
    /// As above; <paramref name="ct"/> ends the chain reads (Go's ctx). As in Go, a read it ended is a
    /// <see cref="ChainUnavailableException"/> whose inner exception is the <see cref="OperationCanceledException"/>.
    /// </summary>
    public VerifyResult VerifySubDid(VerifyRequest req, CancellationToken ct)
    {
        var proof = req.Proof ?? throw new InvalidOperationException("subdid: proof is nil");
        try { SubDidDocument.CheckDid(req.SubDid); }
        catch (InvalidOperationException e) { throw new InvalidOperationException($"subdid: Sub-DID: {e.Message}", e); }
        if (!_chains.TryGetValue(req.Chain, out var chain))
        {
            throw new InvalidOperationException($"subdid: chain \"{req.Chain}\" is not configured");
        }

        VerifyResult Invalid(string reason) => new(SubDidStatus.Invalid, reason, req.Chain, "");

        if (!ConsistentProof(proof, req.SubDid)) return Invalid(SubDidReasons.ResponseMismatch);

        var entry = proof.Chains?.Select(c => c ?? new ChainProof()).FirstOrDefault(c => (c.Chain ?? "") == req.Chain)
            ?? throw new NotAnchoredException(req.Chain);
        var path = entry.Path ?? [];
        if (!IsHash32(entry.TxHash) || !IsHash32(entry.Root) || !path.All(IsHash32)) return Invalid(SubDidReasons.ResponseMismatch);

        string leaf;
        var verdict = SubDidStatus.Active;
        switch (entry.Status)
        {
            case "activated":
                var doc = req.Document ?? throw new DocumentRequiredException();
                if (doc.Id != req.SubDid) return Invalid(SubDidReasons.IdMismatch);
                try { SubDidDocument.ValidateSubDid(doc, proof.RootDid); }
                catch (Exception) { return Invalid(SubDidReasons.IdMismatch); }
                try { SubDidSignature.VerifyRootConsent(doc, proof.RootDid); }
                catch (ConsentInvalidException) { return Invalid(SubDidReasons.ConsentInvalid); }
                leaf = SubDidDocument.DocHash(doc);
                break;
            case "deactivated":
                leaf = Merkle.RevokedLeaf(SubDidDocument.DidAddress(req.SubDid));
                verdict = SubDidStatus.Revoked;
                break;
            default:
                return Invalid(SubDidReasons.ResponseMismatch);
        }

        // Offline first: a wrong path never costs an RPC call.
        if (!Merkle.VerifyProof(leaf, path, entry.Root)) return Invalid(SubDidReasons.ProofMismatch);

        var chainId = Read(req.Chain, () => chain.Client.ChainId(ct));
        if (chainId != chain.ChainId)
        {
            throw new ChainMismatchException($"chain {req.Chain}: node reports {chainId}, want {chain.ChainId}");
        }
        var receipt = Read(req.Chain, () => chain.Client.TransactionReceipt(entry.TxHash, ct))
            ?? throw new ChainUnavailableException($"chain {req.Chain}: receipt {entry.TxHash} is empty");
        if (receipt.Status != 1) return Invalid(SubDidReasons.NoAnchor);

        var written = LastWriterAnchor(receipt, chain.Registry, proof);
        if (written == null) return Invalid(SubDidReasons.NoAnchor);
        if (written.Root != entry.Root) return Invalid(SubDidReasons.RootMismatch);

        if (!Read(req.Chain, () => DidRegistry.HasRole(chain.Client, chain.Registry, DidRegistry.SubtreeWriterRole, written.Writer, ct)))
        {
            return Invalid(SubDidReasons.WriterRevoked);
        }
        return new VerifyResult(verdict, "", req.Chain, entry.TxHash);
    }

    private static T Read<T>(string chain, Func<T> read)
    {
        try { return read(); }
        catch (Exception e) { throw new ChainUnavailableException($"chain {chain}: {e.Message}", e); }
    }

    private static bool IsHash32(string? s) => s != null && Hash32.IsMatch(s);

    private static bool ConsistentProof(ProofResponse proof, string subDid)
    {
        if (proof.Did != subDid) return false;
        try { SubDidDocument.CheckDid(proof.RootDid ?? ""); }
        catch (InvalidOperationException) { return false; }
        if (SubDidDocument.DidPrefix(proof.RootDid!) != SubDidDocument.DidPrefix(subDid) || proof.RootDid == subDid) return false;
        return IsHash32(proof.TreeIndex) || (string.IsNullOrEmpty(proof.TreeIndex) && (proof.Chains?.Count ?? 0) == 0);
    }

    private static WriterAnchor? LastWriterAnchor(TransactionReceiptLike receipt, string registry, ProofResponse proof)
    {
        List<WriterAnchor> anchors;
        try { anchors = DidRegistry.DecodeWriterAnchors(receipt, registry); }
        catch (Exception) { return null; } // an undecodable event proves nothing
        var root = SubDidDocument.DidAddress(proof.RootDid);
        var treeIndex = new BigInteger(Hex.Decode(proof.TreeIndex), isUnsigned: true, isBigEndian: true);
        return anchors.LastOrDefault(a => a.Did == root && a.TreeIndex == treeIndex);
    }
}
