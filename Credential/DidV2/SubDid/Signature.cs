using System.Text.Json;
using System.Text.RegularExpressions;
using Org.BouncyCastle.Asn1.Sec;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;

namespace Pila.CredentialSdk.DidComm.Credential.DidV2.SubDid;

/// <summary>Go's <c>ErrConsentInvalid</c>: the root consent is malformed or not signed by the root DID.</summary>
public sealed class ConsentInvalidException(string detail, Exception? inner = null)
    : InvalidOperationException("subdid: root consent invalid: " + detail, inner);

/// <summary>Go's <c>ErrPossessionInvalid</c>: the Sub-DID signature is malformed or not signed by the Sub-DID.</summary>
public sealed class PossessionInvalidException(string detail, Exception? inner = null)
    : InvalidOperationException("subdid: sub-DID signature invalid: " + detail, inner);

public static class SubDidSignature
{
    public const string RootConsentPrefix = "Sub-DID ";
    private const string RootConsentKey = "rootConsent";
    private static readonly Regex StoredSignaturePattern = new(@"\A0x[0-9a-f]{130}\z", RegexOptions.Compiled);

    public static byte[] NormalizeSignature(byte[] sig)
    {
        if (sig.Length != 65) throw new InvalidOperationException($"subdid: signature is {sig.Length} bytes, want 65");
        var output = (byte[])sig.Clone();
        output[64] = output[64] switch
        {
            0 or 1 => (byte)(output[64] + 27),
            27 or 28 => output[64],
            _ => throw new InvalidOperationException($"subdid: signature v = {output[64]}, want 0, 1, 27 or 28")
        };
        var n = SecNamedCurves.GetByName("secp256k1").N;
        var halfN = n.ShiftRight(1);
        var s = new Org.BouncyCastle.Math.BigInteger(1, output, 32, 32);
        if (s.CompareTo(halfN) > 0) throw new InvalidOperationException("subdid: signature s is above n/2");
        return output;
    }

    public static byte[] RootConsentDigest(string subDid) => EthCrypto.HashMessage(RootConsentPrefix + subDid);

    public static byte[] SignRootConsent(string subDid, IDidSigner root)
    {
        SubDidDocument.CheckDid(subDid);
        return NormalizeSignature(root.Sign(RootConsentDigest(subDid)));
    }

    public static void SetRootConsent(DidDocument doc, byte[] sig)
    {
        byte[] normalized;
        try { normalized = NormalizeSignature(sig); }
        catch (InvalidOperationException e) { throw new ConsentInvalidException(e.Message, e); }
        var meta = doc.DidDocumentMetadata == null
            ? new Dictionary<string, object>()
            : new Dictionary<string, object>(doc.DidDocumentMetadata);
        meta[RootConsentKey] = Hex.ToHex(normalized);
        doc.DidDocumentMetadata = DidV2Document.SortObject(meta);
    }

    public static byte[] GetRootConsent(DidDocument doc)
    {
        if (doc == null) throw new ConsentInvalidException("document is nil");
        if (doc.DidDocumentMetadata == null || !doc.DidDocumentMetadata.TryGetValue(RootConsentKey, out var value))
        {
            throw new ConsentInvalidException("rootConsent is missing");
        }
        // DidDocument.Parse (and so a resolved document) holds metadata strings as JsonElement.
        if (value is JsonElement { ValueKind: JsonValueKind.String } element) value = element.GetString()!;
        if (value is not string s || !StoredSignaturePattern.IsMatch(s))
        {
            throw new ConsentInvalidException("rootConsent must be 0x followed by 130 lowercase hex characters");
        }
        var sig = Hex.Decode(s);
        if (sig[64] is not 27 and not 28) throw new ConsentInvalidException($"rootConsent v = {sig[64]}, want 27 or 28");
        try { NormalizeSignature(sig); }
        catch (InvalidOperationException e) { throw new ConsentInvalidException(e.Message, e); }
        return sig;
    }

    public static void VerifyRootConsent(DidDocument subDoc, string rootDid)
    {
        var sig = GetRootConsent(subDoc);
        try { SubDidDocument.CheckDid(rootDid); }
        catch (Exception e) { throw new ConsentInvalidException($"root DID: {e.Message}", e); }
        try { SubDidDocument.CheckDid(subDoc.Id); }
        catch (Exception e) { throw new ConsentInvalidException($"Sub-DID: {e.Message}", e); }
        try { CheckSigner(RootConsentDigest(subDoc.Id), sig, SubDidDocument.DidAddress(rootDid)); }
        catch (Exception e) { throw new ConsentInvalidException(e.Message, e); }
    }

    public static byte[] SignatureDigest(string documentHash) => EthCrypto.HashMessage(Hex.Decode(documentHash));

    public static byte[] SignDocument(DidDocument doc, IDidSigner sub)
    {
        var h = SubDidDocument.DocHash(doc);
        return NormalizeSignature(sub.Sign(SignatureDigest(h)));
    }

    public static void VerifyDocumentSignature(DidDocument doc, byte[] sig)
    {
        try
        {
            var normalized = NormalizeSignature(sig);
            if (doc == null) throw new InvalidOperationException("document is nil");
            CheckSigner(SignatureDigest(SubDidDocument.DocHash(doc)), normalized, SubDidDocument.DidAddress(doc.Id));
        }
        catch (Exception e) { throw new PossessionInvalidException(e.Message, e); }
    }

    private static void CheckSigner(byte[] digest, byte[] storedSig, string address)
    {
        var recovered = EthCrypto.RecoverAddress(digest, storedSig);
        if (recovered != address)
        {
            throw new InvalidOperationException($"signed by {recovered}, not by {address}");
        }
    }
}
