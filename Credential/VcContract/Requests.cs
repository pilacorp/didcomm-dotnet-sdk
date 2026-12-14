using Pila.CredentialSdk.DidComm.Credential.DidV2;

namespace Pila.CredentialSdk.DidComm.Credential.VcContract;

/// <summary>Proof components for the legacy contract-view check (Go <c>vccontract.VerifyRequest</c>).</summary>
public class VerifyRequest
{
    public string IssuerAddress { get; set; } = "";
    public ulong TreeIndex { get; set; }
    /// <summary>VC hash, 32-byte hex ("0x" optional). Compute it from the credential yourself.</summary>
    public string Leaf { get; set; } = "";
    /// <summary>Sibling hashes, bottom-up. Empty for a single-leaf tree.</summary>
    public IReadOnlyList<string>? Proof { get; set; }

    public virtual void Validate()
    {
        if (!Hex.IsAddress(IssuerAddress))
        {
            throw new InvalidOperationException($"invalid issuer address: \"{IssuerAddress}\"");
        }
        CheckHashLength(Leaf, "invalid leaf");
        for (var i = 0; i < (Proof?.Count ?? 0); i++)
        {
            CheckHashLength(Proof![i], $"invalid proof element at index {i}");
        }
    }

    // Length only, as Go: non-hex characters are refused when the value is decoded.
    private protected static void CheckHashLength(string? value, string what)
    {
        var s = value ?? "";
        if (s.StartsWith("0x", StringComparison.Ordinal)) s = s[2..];
        if (s.Length != 64)
        {
            throw new InvalidOperationException($"{what}: expected 64 hex chars (32 bytes), got {s.Length}");
        }
    }
}

/// <summary>Proof components plus the anchoring transaction (Go <c>vccontract.VerifyByTxRequest</c>).</summary>
public sealed class VerifyByTxRequest : VerifyRequest
{
    // IssuerAddress: take it from the VC and your trust list, never from the proof bundle.
    // TreeIndex is ignored here: the current contract records no tree index.
    public string TxHash { get; set; } = "";
    /// <summary>Optional: narrows the lookup to one already-trusted emitter.</summary>
    public string ContractAddress { get; set; } = "";

    public override void Validate()
    {
        base.Validate();
        CheckHashLength(TxHash, "invalid tx hash");
        if (!string.IsNullOrEmpty(ContractAddress) && !Hex.IsAddress(ContractAddress))
        {
            throw new InvalidOperationException($"invalid contract address: \"{ContractAddress}\"");
        }
    }
}

public enum CredentialRegistryError
{
    NoContractAddress,
    TxNotFound,
    TxReverted,
    RootNotAnchored,
    UntrustedContract,
}

/// <summary>Go's <c>vccontract.Err*</c> sentinels; match on <see cref="Error"/>.</summary>
public sealed class CredentialRegistryException(CredentialRegistryError error, string message)
    : InvalidOperationException(message)
{
    public CredentialRegistryError Error { get; } = error;
}
