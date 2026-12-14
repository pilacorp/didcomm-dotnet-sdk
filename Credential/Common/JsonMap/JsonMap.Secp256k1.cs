using System.Security.Cryptography;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.Dto;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using static Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;

namespace Pila.CredentialSdk.DidComm.Credential.Common.JsonMap;

// EcdsaSecp256k1Signature2019: a Linked Data Signature with a detached JWS (b64:false) over the same two digests
// ecdsa-rdfc-2019 uses. secp256k1 has no Data Integrity cryptosuite.
public partial class JsonMap
{
    private const string Secp256k1SuiteContext = "https://w3id.org/security/suites/secp256k1-2019/v1";

    private static readonly string[] ContextsDefiningSecp256k1Suite =
    [
        "https://www.w3.org/2018/credentials/v1",
        "https://www.w3.org/2018/credentials/v1.jsonld",
        "https://w3id.org/security/v2",
        Secp256k1SuiteContext,
    ];

    /// <summary>The proof type to issue for the key a verification method holds (Go SigningSuiteForKey).</summary>
    public static string SigningSuiteForKey(VerificationMethodKeyKind kind) => kind switch
    {
        VerificationMethodKeyKind.P256 => DataIntegrityProof,
        VerificationMethodKeyKind.Secp256k1 => EcdsaSecp256k1Signature2019,
        _ => throw new NotSupportedException($"unsupported key kind {kind} for JSON-LD signing"),
    };

    /// <summary>Adds an EcdsaSecp256k1Signature2019 proof with a raw secp256k1 private-key hex.</summary>
    public void AddEcdsaSecp256k1Proof(string privateKeyHex, string verificationMethod, string proofPurpose,
        ECPublicKeyParameters? vmPublicKey = null, string? challenge = null, string? domain = null)
        => AddEcdsaSecp256k1Proof(digest => EcdsaSigner.Sign(digest, privateKeyHex), verificationMethod, proofPurpose,
            vmPublicKey, challenge, domain);

    /// <summary>
    /// Adds an EcdsaSecp256k1Signature2019 proof with a caller-supplied signer: <paramref name="sign"/> receives
    /// the 32-byte digest and returns 64 (r||s) or 65 (r||s||v) bytes.
    /// </summary>
    public void AddEcdsaSecp256k1Proof(Func<byte[], byte[]> sign, string verificationMethod, string proofPurpose,
        ECPublicKeyParameters? vmPublicKey = null, string? challenge = null, string? domain = null)
    {
        RequireSigningArguments(sign, verificationMethod, proofPurpose);
        RestoringContextOnFailure(() =>
        {
            AddSecp256k1ContextWithoutChangingMeaning();
            if (vmPublicKey != null && !IsCurve(vmPublicKey, "secp256k1"))
            {
                throw new InvalidOperationException(
                    $"{EcdsaSecp256k1Signature2019} needs a secp256k1 key, but verification method \"{verificationMethod}\" holds a key on another curve");
            }
            var proof = NewProof(EcdsaSecp256k1Signature2019, verificationMethod, proofPurpose, challenge, domain);
            var header = JwsDetached.EncodeHeader(JwsDetached.AlgEs256K);
            var digest = SHA256.HashData(JwsDetached.SigningInput(header, EcdsaHashData(proof)));
            var signature = JoseSecp256k1Signature(sign(digest));
            SelfCheck(vmPublicKey, digest, signature, verificationMethod);
            proof.Jws = header + ".." + Base64UrlEncode(signature);
            AppendProof(proof);
        });
    }

    // The one 64-byte r||s form JOSE wants: the recovery byte dropped and s folded to the low half.
    private static byte[] JoseSecp256k1Signature(byte[] signature)
    {
        if (signature.Length is not (64 or 65))
        {
            throw new InvalidOperationException(
                $"{EcdsaSecp256k1Signature2019} expects a 64-byte secp256k1 signature (r||s), got {signature.Length}; the signer does not match the verification method");
        }
        var n = SecNamedCurves.GetByName("secp256k1").N;
        var result = signature[..64];
        var s = new BigInteger(1, signature, 32, 32);
        if (s.CompareTo(n.ShiftRight(1)) > 0)
        {
            var low = n.Subtract(s).ToByteArrayUnsigned();
            Array.Clear(result, 32, 32);
            low.CopyTo(result, 64 - low.Length);
        }
        return result;
    }

    // The suite context defines "proof" at the document root, so a document using its own term of that name
    // would be signed saying something else: refuse then.
    private void AddSecp256k1ContextWithoutChangingMeaning()
    {
        var context = ContextElement();
        var entries = context == null ? new List<object>() : ContextEntries(context.Value);
        if (context is { ValueKind: System.Text.Json.JsonValueKind.String or System.Text.Json.JsonValueKind.Array }
            && entries.Any(e => e is string s && ContextsDefiningSecp256k1Suite.Contains(s)))
        {
            return;
        }

        var before = DocumentDigest();
        if (context is not { ValueKind: System.Text.Json.JsonValueKind.String or System.Text.Json.JsonValueKind.Array })
        {
            throw new InvalidOperationException(context == null
                ? $"document has no @context, so {EcdsaSecp256k1Signature2019} cannot be expanded"
                : "document @context has unexpected type");
        }
        entries.Add(Secp256k1SuiteContext);
        this[ContextField] = entries;

        byte[] after;
        try
        {
            after = DocumentDigest();
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException(
                $"adding \"{Secp256k1SuiteContext}\" stopped the document from canonicalizing; a term it defines collides with one this document uses: {e.Message}", e);
        }
        if (!before.AsSpan().SequenceEqual(after))
        {
            throw new InvalidOperationException(
                $"adding \"{Secp256k1SuiteContext}\" changed what the document says; it defines proof at the root");
        }
    }

    private bool VerifySecp256k1(DidDocument doc, Proof proof)
    {
        var vm = FindVm(doc, proof.VerificationMethod);
        if (VerificationMethodKeyKindExtensions.FromEntry(vm) != VerificationMethodKeyKind.Secp256k1)
        {
            throw new InvalidOperationException(
                $"{EcdsaSecp256k1Signature2019}: verification method \"{proof.VerificationMethod}\" does not hold a secp256k1 key");
        }
        var publicKey = VerificationMethodMaterial.EcPublicKeyForKind(vm, VerificationMethodKeyKind.Secp256k1);
        var parts = JwsDetached.SplitDetachedJws(proof.Jws ?? "")
            ?? throw new InvalidOperationException($"{EcdsaSecp256k1Signature2019}: malformed detached JWS");
        var alg = JwsDetached.AlgFromEncodedHeader(parts[0]);
        if (alg != JwsDetached.AlgEs256K)
        {
            throw new InvalidOperationException($"{EcdsaSecp256k1Signature2019}: jws alg must be {JwsDetached.AlgEs256K}, got {alg}");
        }
        // Strict base64url, exactly 64 bytes, low-S: one accepted spelling per signature.
        var signature = JwsDetached.DecodeCanonicalSignature(parts[1]);
        if (signature.Length != 64)
        {
            throw new InvalidOperationException($"{EcdsaSecp256k1Signature2019}: jws signature is {signature.Length} bytes, want 64");
        }
        var halfN = SecNamedCurves.GetByName("secp256k1").N.ShiftRight(1);
        if (new BigInteger(1, signature, 32, 32).CompareTo(halfN) > 0)
        {
            throw new InvalidOperationException($"{EcdsaSecp256k1Signature2019}: jws signature is not low-S");
        }
        // The received header goes back into the signing input, so every header field is covered.
        var digest = SHA256.HashData(JwsDetached.SigningInput(parts[0], EcdsaHashData(proof)));
        if (!EcdsaRawVerifier.Verify(publicKey, digest, signature))
        {
            throw new InvalidOperationException($"{EcdsaSecp256k1Signature2019} signature verification failed");
        }
        StrictPurposeCheck.Enforce(doc, vm, proof.ProofPurpose, proof.Created);
        return true;
    }
}
