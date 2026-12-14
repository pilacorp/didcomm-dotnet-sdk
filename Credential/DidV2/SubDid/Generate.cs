using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;

namespace Pila.CredentialSdk.DidComm.Credential.DidV2.SubDid;

public sealed class SubDidResult
{
    public string Did { get; set; } = "";
    public DidDocument Document { get; set; } = new();
    public string Type { get; set; } = "";
    public string Signature { get; set; } = "";
}

public static class SubDidGenerate
{
    public static SubDidResult GenerateSubDid(
        string rootDid,
        string subId,
        string subPublicKeyHex,
        byte didType,
        Dictionary<string, object>? metadata,
        IDidSigner rootSigner,
        IDidSigner subSigner,
        params VerificationMethodSpec[] extraVms)
    {
        if (rootSigner == null || subSigner == null) throw new InvalidOperationException("subdid: root signer and Sub-DID signer are required");
        if (DidTypes.ToName(didType) == "unknown") throw new InvalidOperationException($"subdid: unknown DID type {didType}");
        SubDidDocument.ParseSubId(subId);
        var pubBytes = Hex.Decode(subPublicKeyHex);
        if (pubBytes.Length != 33) throw new InvalidOperationException("subdid: Sub-DID public key: expected compressed secp256k1");
        var subDid = SubDidDocument.SubDidFor(rootDid, subPublicKeyHex);
        var consent = SubDidSignature.SignRootConsent(subDid, rootSigner);
        var docMetadata = metadata == null ? new Dictionary<string, object>() : new Dictionary<string, object>(metadata);
        docMetadata["subId"] = subId;
        DidDocument doc;
        try { doc = DidV2Document.GenerateDidDocument(subPublicKeyHex, subDid, "", rootDid, didType, docMetadata, extraVms); }
        catch (InvalidOperationException e) { throw new InvalidOperationException($"subdid: build document: {e.Message}", e); }
        SubDidSignature.SetRootConsent(doc, consent);
        SubDidDocument.ValidateSubDid(doc, rootDid);
        try { SubDidSignature.VerifyRootConsent(doc, rootDid); }
        catch (Exception e)
        {
            throw new ConsentInvalidException($"the root signer does not hold the primary key of {rootDid}: {e.Message}", e);
        }
        var sig = SubDidSignature.SignDocument(doc, subSigner);
        try { SubDidSignature.VerifyDocumentSignature(doc, sig); }
        catch (Exception e)
        {
            throw new PossessionInvalidException($"the Sub-DID signer does not hold the key of {subDid}: {e.Message}", e);
        }
        return new SubDidResult
        {
            Did = subDid,
            Document = doc,
            Type = DidTypes.ToName(didType),
            Signature = Hex.ToHex(sig)
        };
    }
}
