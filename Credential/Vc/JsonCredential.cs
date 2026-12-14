using System.Security.Cryptography;
using Pila.CredentialSdk.DidComm.Credential.Common.Dto;
using Pila.CredentialSdk.DidComm.Credential.Common.Signers;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using JsonMapType = Pila.CredentialSdk.DidComm.Credential.Common.JsonMap.JsonMap;

namespace Pila.CredentialSdk.DidComm.Credential.Vc;

/// <summary>
/// JSON-LD Verifiable Credential with embedded proofs (Go vc.JSONCredential).
/// </summary>
public class JsonCredential : ICredential
{
    private readonly CredentialData _data;

    internal JsonCredential(CredentialData data) => _data = data;

    /// <summary>
    /// Creates a new JSON credential from CredentialContents.
    /// </summary>
    public static JsonCredential NewJsonCredential(CredentialContents vcc, params CredentialOpt[] opts)
    {
        var credential = new JsonCredential(CredentialHelper.SerializeCredentialContents(vcc));
        credential.ExecuteOptions(Credential.GetOptions(opts));
        return credential;
    }

    /// <summary>
    /// Parses a JSON credential from raw JSON bytes. Verifies nothing unless an option asks.
    /// </summary>
    public static JsonCredential ParseJsonCredential(byte[] rawJson, params CredentialOpt[] opts)
    {
        if (rawJson == null || CredentialHelper.TryParseObject(rawJson, GoShape.JsonLdMaxDepth) is not { } members)
        {
            throw new ArgumentException("invalid JSON format");
        }
        var data = CredentialHelper.ToData(members);
        CredentialHelper.RequireCredentialProperties(data);

        var credential = new JsonCredential(data);
        credential.ExecuteOptions(Credential.GetOptions(opts));
        return credential;
    }

    /// <summary>
    /// Signs with a raw P-256 private-key hex (ecdsa-rdfc-2019). For a secp256k1 verification method use
    /// <see cref="AddProofByProvider"/> or <see cref="AddProofByKey"/>.
    /// </summary>
    public void AddProof(string privateKeyHex, params CredentialOpt[] opts) =>
        AddProofByProvider(P256Provider.FromHex(privateKeyHex), opts);

    /// <summary>
    /// Adds a proof signed by <paramref name="signer"/>, bound to the method
    /// <see cref="CredentialOpts.WithVerificationMethodKey"/> pins, or by default the issuer's only method / latest
    /// active assertionMethod one. The suite follows that key: P-256 gives ecdsa-rdfc-2019, secp256k1 gives
    /// EcdsaSecp256k1Signature2019. Signing needs a resolver.
    /// </summary>
    public void AddProofByProvider(ISignerProvider signer, params CredentialOpt[] opts)
    {
        ArgumentNullException.ThrowIfNull(signer);
        Sign(_ => signer, opts);
    }

    /// <summary>
    /// As <see cref="AddProofByProvider"/> with an in-memory private key on whichever curve the verification method
    /// uses, returning the serialized credential.
    /// </summary>
    public object AddProofByKey(string privateKeyHex, params CredentialOpt[] opts)
    {
        if (string.IsNullOrEmpty(privateKeyHex))
        {
            throw new ArgumentException("private key is required", nameof(privateKeyHex));
        }
        Sign(kind => kind == VerificationMethodKeyKind.Secp256k1
            ? new DefaultProvider(privateKeyHex)
            : P256Provider.FromHex(privateKeyHex), opts);
        return Serialize();
    }

    private void Sign(Func<VerificationMethodKeyKind, ISignerProvider> signerFor, CredentialOpt[] opts)
    {
        var options = PrepareSigning(opts);
        var (vm, kind) = ResolveSigningMethod(options);
        var suite = JsonMapType.SigningSuiteForKey(kind);
        var publicKey = VerificationMethodMaterial.EcPublicKeyForKind(vm, kind);
        var signer = signerFor(kind);

        if (suite == JsonMapType.EcdsaSecp256k1Signature2019)
        {
            _data.AddEcdsaSecp256k1Proof(signer.Sign, vm.Id, "assertionMethod", publicKey);
        }
        else
        {
            _data.AddECDSAProof(signer.Sign, vm.Id, "assertionMethod", publicKey);
        }
    }

    // Proofs are appended, so "replace" has no meaning here; content checks run before the signer is called.
    internal CredentialOptions PrepareSigning(CredentialOpt[] opts)
    {
        var options = Credential.GetOptions(opts);
        RefuseReplaceProof(options);
        options.IsVerifyProof = false;
        ExecuteOptions(options);
        return options;
    }

    private static void RefuseReplaceProof(CredentialOptions options)
    {
        if (options.IsReplaceProof)
        {
            throw new InvalidOperationException(
                "WithReplaceProof does not apply to JSON-LD: proofs are appended to the proof set, not replaced; " +
                "build a new credential without the proof to re-sign");
        }
    }

    internal (VerificationMethodEntry Vm, VerificationMethodKeyKind Kind) ResolveSigningMethod(CredentialOptions options)
    {
        var issuer = JsonMapType.DidFromField(_data.GetValueOrDefault("issuer"))
            ?? throw new InvalidOperationException("issuer is missing or invalid");
        var vm = ResolveSigningVm.Resolve(issuer, "assertionMethod", options.VerificationMethodKey,
            options.RequireResolver("signing")).Vm;
        var kind = VerificationMethodKeyKindExtensions.FromEntry(vm);
        return kind == VerificationMethodKeyKind.Unknown
            ? throw new InvalidOperationException($"verification method \"{vm.Id}\" has an unrecognized key type")
            : (vm, kind);
    }

    internal CredentialData Data => _data;

    /// <summary>SHA-256 of the canonicalized document without its proof.</summary>
    public byte[] GetSigningInput() => _data.DocumentDigest();

    /// <summary>
    /// The 32-byte digest an external signer signs for <paramref name="proof"/> (do not hash it again), from the
    /// <see cref="GetSigningInput"/> digest and the proof options.
    /// </summary>
    public byte[] CreateProofSigning(byte[] docHash, Proof proof) => SHA256.HashData(_data.ProofHashData(docHash, proof));

    /// <summary>
    /// Attaches a proof signed outside the SDK. With <see cref="CredentialOpts.WithVerifyProof"/> an
    /// ecdsa-rdfc-2019 proof is checked before it is attached; without it nothing about the signature is checked.
    /// This call adds no @context.
    /// </summary>
    public void AddCustomProof(Proof proof, params CredentialOpt[] opts)
    {
        ArgumentNullException.ThrowIfNull(proof);
        var options = Credential.GetOptions(opts);
        RefuseReplaceProof(options);

        if (proof is { Type: JsonMapType.DataIntegrityProof, Cryptosuite: JsonMapType.ECDSARDFC2019 }
            && proof.ProofValue?.StartsWith(JsonMapType.MultibaseBase58BtcPrefix, StringComparison.Ordinal) != true)
        {
            throw new ArgumentException("proofValue must be multibase base58btc (\"z\" prefix); hex proofs are no longer issued");
        }
        if (options.VerificationMethodKey.Length > 0)
        {
            throw new InvalidOperationException(
                "WithVerificationMethodKey cannot be applied by AddCustomProof: set proof.VerificationMethod on the proof you sign");
        }

        if (options.IsVerifyProof)
        {
            _data.VerifyDetachedProof(options.RequireResolver(), proof);
        }
        options.IsVerifyProof = false;
        ExecuteOptions(options);

        _data.AddCustomProof(proof);
    }

    /// <summary>
    /// Verifies every proof (or the one <see cref="CredentialOpts.WithProofVerificationMethod"/> selects) and
    /// requires at least one of the checked proofs to be signed by the issuer.
    /// </summary>
    public void Verify(params CredentialOpt[] opts)
    {
        var options = Credential.GetOptions(opts);
        options.IsVerifyProof = true;
        ExecuteOptions(options);
    }

    public object Serialize()
    {
        RequireProof("serialization");
        return _data.ToMap();
    }

    public string Hash()
    {
        RequireProof("hashing");
        return Convert.ToHexString(_data.CredentialDigest()).ToLowerInvariant();
    }

    private void RequireProof(string operation)
    {
        if (_data.GetValueOrDefault("proof") == null)
        {
            throw new InvalidOperationException($"credential must have proof before {operation}");
        }
    }

    /// <summary>
    /// Gets the credential contents as JSON bytes.
    /// </summary>
    public byte[] GetContents() => CredentialHelper.GoJson(CredentialHelper.Model(_data));

    public new string GetType() => "JSON";

    public object? ExtractField(string path) => CredentialHelper.ExtractField(_data, path);

    internal void ExecuteOptions(CredentialOptions options) =>
        CredentialHelper.RunChecks(_data, options, () => VerifyProofs(options));

    private void VerifyProofs(CredentialOptions options)
    {
        var target = options.ProofVerificationMethod;
        if (!_data.VerifyProof(options.RequireResolver(), target))
        {
            throw new InvalidOperationException("invalid proof");
        }

        // Go's JSON-LD Verify does not bind the signer to `issuer`, so any DID holder can
        // sign a document that names another issuer and it passes (reference: "do not copy").
        // Require the binding: one of the verified proofs must be the issuer's. Others may be co-signers; the key
        // of each proof came from the document of its SignerDid, so a co-signer cannot pass for the issuer.
        var proofs = _data.Proofs();
        if (!string.IsNullOrEmpty(target))
        {
            proofs = [proofs.First(p => p.VerificationMethod == target)];
        }
        // A selective-disclosure holder may reveal no issuer at all (VC-230). Nothing is claimed, so there is nobody
        // to impersonate; an issuer that is present but unreadable is still refused.
        if (!_data.ContainsKey("issuer") && proofs.All(p => p.Cryptosuite == "ecdsa-sd-2023"))
        {
            return;
        }
        var issuer = JsonMapType.DidFromField(_data.GetValueOrDefault("issuer"))
            ?? throw new InvalidOperationException("credential has no issuer to bind the proof to");
        var signers = proofs.Select(_data.SignerDid).ToList();
        if (!signers.Contains(issuer))
        {
            throw new InvalidOperationException(
                $"proof signer DID \"{string.Join(", ", signers)}\" does not match credential issuer \"{issuer}\"");
        }
    }
}
