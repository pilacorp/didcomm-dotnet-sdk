using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.DidV2;

namespace Pila.CredentialSdk.DidComm.Credential.Did;

public static class DidDocuments
{
    public const string CidContext = "https://www.w3.org/ns/cid/v1";
    public const string Secp256k1VmType = "EcdsaSecp256k1VerificationKey2019";
    public const string MultikeyVmType = "Multikey";

    /// <summary>
    /// The DID v1 document (Go's <c>did.generateDIDDocument</c>): security/v1 first, self-controlled.
    /// A non-empty type or hash overrides the same metadata key; empty ones add nothing.
    /// </summary>
    public static DidDocument BuildDidDocument(string publicKeyHex, string didIdentifier, string didType = "people",
        IReadOnlyDictionary<string, object>? metadata = null, string hash = "")
    {
        var docMetadata = new Dictionary<string, object>(metadata ?? new Dictionary<string, object>());
        if (!string.IsNullOrEmpty(didType)) docMetadata["type"] = didType;
        if (!string.IsNullOrEmpty(hash)) docMetadata["hash"] = hash;
        var vm = new VerificationMethodEntry
        {
            Id = $"{didIdentifier}#key-1",
            Type = Secp256k1VmType,
            Controller = didIdentifier,
            PublicKeyHex = publicKeyHex.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? publicKeyHex.ToLowerInvariant() : "0x" + publicKeyHex.ToLowerInvariant()
        };
        return new DidDocument
        {
            Context = ["https://w3id.org/security/v1", "https://www.w3.org/ns/did/v1"],
            Id = didIdentifier,
            Controller = didIdentifier,
            VerificationMethod = [vm],
            Authentication = [vm.Id],
            AssertionMethod = [vm.Id],
            DidDocumentMetadata = docMetadata
        };
    }

    public static string CanonicalVmId(string did, string idOrFragment) =>
        idOrFragment.StartsWith('#') ? did + idOrFragment : idOrFragment;
}
