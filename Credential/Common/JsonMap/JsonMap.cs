using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Newtonsoft.Json.Linq;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto.Parameters;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.Dto;
using Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;

namespace Pila.CredentialSdk.DidComm.Credential.Common.JsonMap;

/// <summary>
/// JSON-LD map with Go go-credential-sdk jsonmap parity for signing and verification: proof set, dispatch,
/// ecdsa-rdfc-2019 and external signing here; the other suites in the partial files.
/// </summary>
public partial class JsonMap : Dictionary<string, object>
{
    public const string JwtProof2020 = "JwtProof2020";
    public const string EcdsaSecp256k1Signature2019 = "EcdsaSecp256k1Signature2019";
    public const string DataIntegrityProof = "DataIntegrityProof";
    public const string ECDSARDFC2019 = "ecdsa-rdfc-2019";
    public const string ECDSASD2023 = "ecdsa-sd-2023";
    public const string ECDSASECPKEY = "EcdsaSecp256k1VerificationKey2019";
    public const string JsonWebSignature2020 = "JsonWebSignature2020";
    public const string JsonWebKey2020 = "JsonWebKey2020";
    public const string MultibaseBase58BtcPrefix = "z";

    private const string ProofField = "proof";
    private const string ContextField = "@context";
    private const string CredentialsV2Context = "https://www.w3.org/ns/credentials/v2";
    private const string DataIntegrityV2Context = "https://w3id.org/security/data-integrity/v2";

    public byte[] ToJSON()
    {
        var data = JsonSerializer.Serialize(this);
        return Encoding.UTF8.GetBytes(data);
    }

    public Dictionary<string, object> ToMap()
    {
        var json = JsonSerializer.Serialize(this);
        return JsonSerializer.Deserialize<Dictionary<string, object>>(json)
            ?? throw new InvalidOperationException("Failed to unmarshal JSONMap");
    }

    // ------------------------------------------------------------------------------- ecdsa-rdfc-2019 signing

    /// <summary>
    /// LOW-LEVEL / EXPERT. Signs the document with a raw P-256 private-key hex,
    /// binding the proof to the caller-supplied <paramref name="verificationMethod"/>
    /// and <paramref name="proofPurpose"/> as-is — nothing is resolved and the
    /// suite is fixed to ecdsa-rdfc-2019. The caller is responsible for making the
    /// VM id, the purpose and the key agree. Prefer the high-level
    /// <see cref="Pila.CredentialSdk.DidComm.Credential.Vc.JsonCredential.AddProofByKey"/>,
    /// which resolves the VM for the issuer and selects the suite by key kind.
    /// </summary>
    public void AddECDSAProof(string privateKeyHex, string verificationMethod, string proofPurpose, string didBaseUrl)
        => AddECDSAProof(privateKeyHex, verificationMethod, proofPurpose, didBaseUrl, null);

    /// <summary>
    /// LOW-LEVEL / EXPERT. As the four-argument overload, but when
    /// <paramref name="vmPublicKey"/> is supplied the freshly produced signature
    /// is checked against it before the proof is attached, so a signer bound to
    /// the wrong verification method fails here instead of at the verifier.
    /// </summary>
    public void AddECDSAProof(string privateKeyHex, string verificationMethod, string proofPurpose, string didBaseUrl,
        ECPublicKeyParameters? vmPublicKey, string? challenge = null, string? domain = null)
        => AddECDSAProof(digest => P256Signer.Sign(digest, privateKeyHex), verificationMethod, proofPurpose,
            vmPublicKey, challenge, domain);

    /// <summary>
    /// Adds an ecdsa-rdfc-2019 proof with a caller-supplied signer (HSM/KMS): <paramref name="sign"/> receives
    /// the 32-byte digest, must not hash it again, and returns the 64-byte P-256 r||s.
    /// </summary>
    public void AddECDSAProof(Func<byte[], byte[]> sign, string verificationMethod, string proofPurpose,
        ECPublicKeyParameters? vmPublicKey = null, string? challenge = null, string? domain = null)
    {
        RequireSigningArguments(sign, verificationMethod, proofPurpose);
        RestoringContextOnFailure(() =>
        {
            // The proof config is canonicalized against the document's @context, which must define the
            // Data Integrity terms (VC 1.1 contexts don't).
            EnsureDataIntegrityContext();
            var proof = NewProof(DataIntegrityProof, verificationMethod, proofPurpose, challenge, domain);
            proof.Cryptosuite = ECDSARDFC2019;
            var digest = SHA256.HashData(EcdsaHashData(proof));
            var signature = sign(digest);
            if (signature.Length != 64)
            {
                throw new InvalidOperationException(
                    $"ecdsa-rdfc-2019 expects a 64-byte P-256 signature (r||s) but got {signature.Length}");
            }
            SelfCheck(vmPublicKey, digest, signature, verificationMethod);
            proof.ProofValue = Multibase.EncodeBase58Btc(signature);
            AppendProof(proof);
        });
    }

    // ------------------------------------------------------------------------------- external signing

    public byte[] GetDocumentDigest() => DocumentDigest();

    public byte[] CreateProofSigning(byte[] docHash, Proof proof) => ProofHashData(docHash, proof);

    /// <summary>SHA-256 of the strictly canonicalized document without its proof.</summary>
    public byte[] DocumentDigest() => Canonicalizer.ComputeDigest(Canonicalizer.CanonicalizeWithoutProof(Nullable()));

    /// <summary>
    /// The 64-byte hashData (proof configuration hash || document hash) for an externally signed proof.
    /// The signer must sign SHA-256(hashData). Does not touch @context.
    /// </summary>
    public byte[] ProofHashData(byte[] docHash, Proof proof)
    {
        ArgumentNullException.ThrowIfNull(docHash);
        ArgumentNullException.ThrowIfNull(proof);
        if (docHash.Length != 32)
        {
            throw new ArgumentException("document digest must be 32 bytes");
        }
        var config = SdJsonLd.Canonicalize(ToJObject(ProofConfig(proof)));
        return [.. Canonicalizer.ComputeDigest(config), .. docHash];
    }

    public void AddCustomProof(Proof proof)
    {
        ArgumentNullException.ThrowIfNull(proof);
        AppendProof(proof);
    }

    /// <summary>
    /// Verifies one ecdsa-rdfc-2019 proof against the document as it stands, before it is attached.
    /// Throws when it does not verify. The document is not modified.
    /// </summary>
    public void VerifyDetachedProof(IDidDocumentResolver resolver, Proof proof)
    {
        ArgumentNullException.ThrowIfNull(resolver);
        ArgumentNullException.ThrowIfNull(proof);
        if (proof.Type != DataIntegrityProof || proof.Cryptosuite != ECDSARDFC2019)
        {
            var suite = string.IsNullOrEmpty(proof.Cryptosuite) ? proof.Type : $"{proof.Type}/{proof.Cryptosuite}";
            throw new InvalidOperationException(
                $"a {suite} proof cannot be checked before it is attached; only {DataIntegrityProof}/{ECDSARDFC2019} can");
        }
        if (!VerifyOneProof(resolver.ResolveDocument, proof))
        {
            throw new InvalidOperationException(
                $"the proof does not verify against verification method \"{proof.VerificationMethod}\"; it was signed by another key or over data other than this document");
        }
    }

    // ------------------------------------------------------------------------------- legacy digests

    /// <summary>The digest legacy hex and JsonWebSignature2020 proofs sign: the body only, no proof option.</summary>
    public byte[] LegacyHexCanonicalize() => Canonicalizer.ComputeDigest(
        Canonicalizer.CanonicalizeWithoutProof(Nullable(), legacyStringScalars: true));

    /// <summary>As <see cref="LegacyHexCanonicalize"/> but including the proof (the hash of non-multibase credentials).</summary>
    public byte[] CanonicalizeFull() => Canonicalizer.ComputeDigest(Canonicalizer.CanonicalizeDocument(Nullable()));

    /// <summary>
    /// The JSON-LD credential hash (Go JSONCredential.Hash): the whole document, proof included, strictly
    /// canonicalized when the first proof is multibase, otherwise <see cref="CanonicalizeFull"/> so digests
    /// already anchored on chain do not change.
    /// </summary>
    public byte[] CredentialDigest() => HasMultibaseProof()
        ? Canonicalizer.ComputeDigest(SdJsonLd.Canonicalize(ToJObject(this)))
        : CanonicalizeFull();

    /// <summary>Canonical document digest (alias for DocumentDigest).</summary>
    public byte[] Canonicalize() => DocumentDigest();

    // ------------------------------------------------------------------------------- verification

    /// <summary>
    /// Verifies the proofs over HTTP, resolving DID documents from <paramref name="didBaseUrl"/>.
    /// </summary>
    public bool VerifyProof(string didBaseUrl, string? targetVerificationMethod = null)
    {
        var resolver = new VerificationMethodResolver(didBaseUrl);
        return VerifyProofs(did => resolver.ResolveDocumentAsync(did).GetAwaiter().GetResult(), targetVerificationMethod);
    }

    /// <summary>
    /// Verifies using an injected DID document resolver (offline-capable). Without
    /// <paramref name="targetVerificationMethod"/> every proof must verify; with it only the first proof naming
    /// exactly that verification method is checked. Does not bind the signer to issuer or holder.
    /// </summary>
    public bool VerifyProof(IDidDocumentResolver resolver, string? targetVerificationMethod = null)
    {
        ArgumentNullException.ThrowIfNull(resolver);
        return VerifyProofs(resolver.ResolveDocument, targetVerificationMethod);
    }

    private bool VerifyProofs(Func<string, DidDocument> resolve, string? targetVm)
    {
        var proofs = Proofs();
        if (proofs.Count == 0)
        {
            throw new InvalidOperationException("credential has no proof");
        }
        if (!string.IsNullOrEmpty(targetVm))
        {
            var target = proofs.FirstOrDefault(p => p.VerificationMethod == targetVm)
                ?? throw new InvalidOperationException($"no proof found for verification method \"{targetVm}\"");
            return VerifyOneProof(resolve, target);
        }
        return proofs.All(p => VerifyOneProof(resolve, p));
    }

    private bool VerifyOneProof(Func<string, DidDocument> resolve, Proof proof)
    {
        // The DID comes from the proof's own verification method: never from issuer/holder, and no key is ever
        // taken from the proof (both enabled a real forgery, Go #89).
        var doc = resolve(SignerDid(proof));
        return (proof.Type, proof.Cryptosuite) switch
        {
            (JwtProof2020, _) => VerifyJwtProof2020(doc, proof),
            (EcdsaSecp256k1Signature2019, _) => VerifySecp256k1(doc, proof),
            (DataIntegrityProof, ECDSARDFC2019) => VerifyEcdsaRdfc(doc, proof),
            (DataIntegrityProof, ECDSASD2023) => VerifyEcdsaSd(doc, proof),
            (JsonWebSignature2020, _) => VerifyJws(doc, proof),
            _ => throw new NotSupportedException($"unsupported proof type: {proof.Type}"),
        };
    }

    /// <summary>
    /// The DID that signed <paramref name="proof"/>: what an issuer/holder binding must compare. A JwtProof2020
    /// proof may name its verification method only in the JWS kid.
    /// </summary>
    public string SignerDid(Proof proof)
    {
        var vm = proof.VerificationMethod;
        if (proof.Type == JwtProof2020 && !vm.StartsWith("did:", StringComparison.Ordinal))
        {
            vm = JwtProofVerificationMethod() ?? vm;
        }
        return DidFromVerificationMethod(vm);
    }

    internal static string DidFromVerificationMethod(string verificationMethodUrl)
    {
        if (!verificationMethodUrl.StartsWith("did:", StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                $"proof verificationMethod \"{verificationMethodUrl}\" is not a DID URL; it must name a key in the signer's DID document");
        }
        var hash = verificationMethodUrl.IndexOf('#');
        return hash > 0 ? verificationMethodUrl[..hash] : verificationMethodUrl;
    }

    private static VerificationMethodEntry FindVm(DidDocument doc, string vmUrl) =>
        (string.IsNullOrEmpty(vmUrl) ? null : doc.VerificationMethod?.FirstOrDefault(vm => vm.Id == vmUrl))
        ?? throw new InvalidOperationException($"verification method '{vmUrl}' not found in DID '{doc.Id}' document");

    // P-256 JWKs are decoded here, on-curve check included: VerificationMethodMaterial asks BouncyCastle for the
    // curve by a name it does not know ("P-256") and dereferences null.
    private static ECPublicKeyParameters VmPublicKey(VerificationMethodEntry vm)
    {
        if (vm.PublicKeyJwk is not { Kty: "EC", Crv: "P-256" } jwk)
        {
            return VerificationMethodMaterial.EcPublicKeyFromEntry(vm);
        }
        var x = JwsDetached.DecodeSegment(jwk.X);
        var y = JwsDetached.DecodeSegment(jwk.Y);
        if (x.Length > 32 || y.Length > 32)
        {
            throw new InvalidOperationException("jwk P-256: coordinates must be at most 32 bytes");
        }
        var point = new byte[65];
        point[0] = 4;
        x.CopyTo(point, 33 - x.Length);
        y.CopyTo(point, 65 - y.Length);
        return EcdsaRawVerifier.PublicKeyFromHex(Convert.ToHexString(point), "secp256r1");
    }

    private bool VerifyEcdsaRdfc(DidDocument doc, Proof proof)
    {
        var vm = FindVm(doc, proof.VerificationMethod);
        var publicKey = VmPublicKey(vm);
        var value = proof.ProofValue ?? "";
        bool ok;
        if (value.StartsWith(MultibaseBase58BtcPrefix, StringComparison.Ordinal))
        {
            if (!IsCurve(publicKey, "secp256r1"))
            {
                throw new InvalidOperationException(
                    $"ecdsa-rdfc-2019: verification method \"{proof.VerificationMethod}\" does not use P-256, but this SDK supports P-256 only");
            }
            var signature = Multibase.DecodeBase58Btc(value);
            var digest = SHA256.HashData(EcdsaHashData(proof));
            if (signature.Length != 64)
            {
                throw new InvalidOperationException(
                    $"ecdsa-rdfc-2019 proofValue decodes to {signature.Length} bytes, want 64 (r||s)");
            }
            ok = EcdsaRawVerifier.Verify(publicKey, digest, signature);
        }
        else
        {
            // Legacy hex proofs (SDK <= v1.7.0): the body only, on the key's own curve.
            ok = EcdsaRawVerifier.VerifyHex(publicKey, value, LegacyHexCanonicalize());
        }
        if (!ok)
        {
            return false;
        }
        StrictPurposeCheck.Enforce(doc, vm, proof.ProofPurpose, proof.Created);
        return true;
    }

    // ------------------------------------------------------------------------------- proof set

    /// <summary>
    /// Returns the parsed proofs attached to the document (empty when unsigned), in document order.
    /// An entry that is not an object is an error.
    /// </summary>
    public List<Proof> Proofs() => RawProofList().Select(ParseRawToProof).ToList();

    public static Proof ParseRawToProof(object proof)
    {
        var element = ToElement(proof);
        if (element.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidOperationException($"invalid proof format: expected an object, got {element.ValueKind}");
        }
        // As a Go map: the last duplicate of a key wins.
        return Proof.FromMap(element.EnumerateObject().GroupBy(x => x.Name)
            .Select(g => KeyValuePair.Create(g.Key, (object)g.Last().Value.Clone())));
    }

    /// <summary>True when the first proof carries a multibase proofValue ("z" or "u"), not a legacy hex one.</summary>
    public bool HasMultibaseProof()
    {
        var first = RawProofList().FirstOrDefault();
        if (first == null || ToElement(first) is not { ValueKind: JsonValueKind.Object } o
            || !o.TryGetProperty("proofValue", out var v) || v.ValueKind != JsonValueKind.String)
        {
            return false;
        }
        var value = v.GetString()!;
        return value.StartsWith('z') || value.StartsWith('u');
    }

    /// <summary>The DID of an issuer or holder value: a non-empty string, or an object with a non-empty string id.</summary>
    public static string? DidFromField(object? value)
    {
        if (value == null)
        {
            return null;
        }
        var e = ToElement(value);
        if (e.ValueKind == JsonValueKind.Object && !e.TryGetProperty("id", out e))
        {
            return null;
        }
        return e.ValueKind == JsonValueKind.String && e.GetString() is { Length: > 0 } did ? did : null;
    }

    private List<object> RawProofList()
    {
        if (!TryGetValue(ProofField, out var proof) || proof == null)
        {
            return new List<object>();
        }
        return proof switch
        {
            JsonElement { ValueKind: JsonValueKind.Null } => new List<object>(),
            JsonElement { ValueKind: JsonValueKind.Array } a => a.EnumerateArray().Select(e => (object)e).ToList(),
            IEnumerable<object> list => list.ToList(),
            _ => new List<object> { proof },
        };
    }

    // Existing entries are kept exactly as they are; one proof is an object, several an array.
    private void AppendProof(Proof proof)
    {
        var list = RawProofList();
        list.Add(proof.ToMap());
        this[ProofField] = list.Count == 1 ? list[0] : list;
    }

    // ------------------------------------------------------------------------------- helpers

    private static void RequireSigningArguments(object? signer, string verificationMethod, string proofPurpose)
    {
        ArgumentNullException.ThrowIfNull(signer);
        if (string.IsNullOrEmpty(verificationMethod))
        {
            throw new ArgumentException("verification method is required", nameof(verificationMethod));
        }
        if (string.IsNullOrEmpty(proofPurpose))
        {
            throw new ArgumentException("proof purpose is required", nameof(proofPurpose));
        }
    }

    private static Proof NewProof(string type, string verificationMethod, string proofPurpose,
        string? challenge = null, string? domain = null) => new()
    {
        Type = type,
        Created = Rfc3339.FormatUtcSeconds(DateTimeOffset.UtcNow),
        VerificationMethod = verificationMethod,
        ProofPurpose = proofPurpose,
        Challenge = string.IsNullOrEmpty(challenge) ? null : challenge,
        Domain = domain,
    };

    private static void SelfCheck(ECPublicKeyParameters? vmPublicKey, byte[] digest, byte[] signature, string vm)
    {
        if (vmPublicKey != null && !EcdsaRawVerifier.Verify(vmPublicKey, digest, signature))
        {
            throw new InvalidOperationException(
                $"the signature does not verify against verification method '{vm}'; the signer does not hold that key");
        }
    }

    private static bool IsCurve(ECPublicKeyParameters key, string name) =>
        key.Parameters.N.Equals(SecNamedCurves.GetByName(name).N);

    private byte[] EcdsaHashData(Proof proof) => ProofHashData(DocumentDigest(), proof);

    private static string SignatureField(string proofType) =>
        proofType == EcdsaSecp256k1Signature2019 ? "jws" : "proofValue";

    // Data Integrity 3.2.5: the whole proof object with only the signature field removed, plus the document's
    // @context, whatever the proof itself carries.
    private Dictionary<string, object> ProofConfig(Proof proof)
    {
        var context = ContextElement()
            ?? throw new InvalidOperationException("document is missing the @context needed to canonicalize the proof configuration");
        var config = proof.ToMap();
        config.Remove(SignatureField(proof.Type));
        config[ContextField] = context;
        return config;
    }

    private Dictionary<string, object?> Nullable() => this.ToDictionary(kv => kv.Key, kv => (object?)kv.Value);

    private static JsonElement ToElement(object value) =>
        value is JsonElement e ? e : JsonSerializer.SerializeToElement(value);

    // Dates stay strings (Newtonsoft's default would rewrite them).
    private static JObject ToJObject(Dictionary<string, object> map) =>
        (JObject)SdJsonLd.ParseJson(JsonSerializer.Serialize(map));

    private JObject BodyJObject()
    {
        var body = new Dictionary<string, object>(this);
        body.Remove(ProofField);
        return ToJObject(body);
    }

    private JsonElement? ContextElement() =>
        TryGetValue(ContextField, out var c) && c != null && ToElement(c) is { ValueKind: not JsonValueKind.Null } e
            ? e
            : null;

    private static List<object> ContextEntries(JsonElement context) =>
        (context.ValueKind == JsonValueKind.Array ? context.EnumerateArray().ToList() : new List<JsonElement> { context })
        .Select(e => e.ValueKind == JsonValueKind.String ? (object)e.GetString()! : e)
        .ToList();

    private void EnsureDataIntegrityContext()
    {
        var context = ContextElement();
        if (context == null)
        {
            this[ContextField] = new List<object> { DataIntegrityV2Context };
            return;
        }
        var entries = ContextEntries(context.Value);
        if (entries.Any(e => e is CredentialsV2Context or DataIntegrityV2Context)
            || context.Value.ValueKind is not (JsonValueKind.String or JsonValueKind.Array or JsonValueKind.Object))
        {
            return;
        }
        entries.Add(DataIntegrityV2Context);
        this[ContextField] = entries;
    }

    // Signing adds a context before it knows whether it will succeed.
    private void RestoringContextOnFailure(Action sign)
    {
        var had = TryGetValue(ContextField, out var previous);
        try
        {
            sign();
        }
        catch
        {
            if (had) this[ContextField] = previous!;
            else Remove(ContextField);
            throw;
        }
    }
}
