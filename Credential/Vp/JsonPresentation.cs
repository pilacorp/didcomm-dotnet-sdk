using System.Security.Cryptography;
using Pila.CredentialSdk.DidComm.Credential.Common.Dto;
using Pila.CredentialSdk.DidComm.Credential.Common.Signers;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using JsonMapType = Pila.CredentialSdk.DidComm.Credential.Common.JsonMap.JsonMap;

namespace Pila.CredentialSdk.DidComm.Credential.Vp;

/// <summary>
/// JSON-LD Verifiable Presentation with embedded proofs, signed with the holder's
/// authentication key. Mirrors Go credential/vp json_presentation.go.
/// </summary>
public class JsonPresentation : IPresentation
{
    private readonly PresentationData _data;

    private JsonPresentation(PresentationData data) => _data = data;

    public static JsonPresentation NewJsonPresentation(PresentationContents vpc, params PresentationOpt[] opts)
    {
        var presentation = new JsonPresentation(PresentationHelper.SerializePresentationContents(vpc));
        presentation.ExecuteOptions(Presentation.GetOptions(opts));
        return presentation;
    }

    public static JsonPresentation ParseJsonPresentation(byte[] rawJson, params PresentationOpt[] opts)
    {
        if (rawJson == null || rawJson.Length == 0)
        {
            throw new ArgumentException("JSON string is empty");
        }
        var members = CredentialHelper.TryParseObject(rawJson, GoShape.JsonLdMaxDepth) ?? throw new ArgumentException("invalid JSON format");

        var presentation = new JsonPresentation(PresentationHelper.ToData(members));
        presentation.ExecuteOptions(Presentation.GetOptions(opts));
        return presentation;
    }

    /// <summary>Signs with a raw P-256 private-key hex (ecdsa-rdfc-2019).</summary>
    public void AddProof(string privateKeyHex, params PresentationOpt[] opts) =>
        AddProofByProvider(P256Provider.FromHex(privateKeyHex), opts);

    /// <summary>
    /// Adds a proof signed by <paramref name="signer"/>, bound to the pinned method or the holder's only method /
    /// latest active authentication one. The suite follows that key: P-256 gives ecdsa-rdfc-2019, secp256k1 gives
    /// EcdsaSecp256k1Signature2019. Challenge and domain are signed with the proof.
    /// </summary>
    public void AddProofByProvider(ISignerProvider signer, params PresentationOpt[] opts)
    {
        ArgumentNullException.ThrowIfNull(signer);
        Sign(_ => signer, opts);
    }

    /// <summary>
    /// As <see cref="AddProofByProvider"/> with an in-memory private key on whichever curve the verification method
    /// uses, returning the serialized presentation.
    /// </summary>
    public object AddProofByKey(string privateKeyHex, params PresentationOpt[] opts)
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

    private void Sign(Func<VerificationMethodKeyKind, ISignerProvider> signerFor, PresentationOpt[] opts)
    {
        var options = Presentation.GetOptions(opts);
        RefuseReplaceProof(options);
        options.IsVerifyProof = false; // content checks run before the signer is called
        ExecuteOptions(options);

        var holder = HolderDid() ?? throw new InvalidOperationException("holder is missing or invalid");
        var vm = ResolveSigningVm.Resolve(holder, "authentication", options.VerificationMethodKey,
            options.RequireResolver("signing")).Vm;
        var kind = VerificationMethodKeyKindExtensions.FromEntry(vm);
        if (kind == VerificationMethodKeyKind.Unknown)
        {
            throw new InvalidOperationException($"verification method \"{vm.Id}\" has an unrecognized key type");
        }
        var suite = JsonMapType.SigningSuiteForKey(kind);
        var publicKey = VerificationMethodMaterial.EcPublicKeyForKind(vm, kind);
        var signer = signerFor(kind);

        if (suite == JsonMapType.EcdsaSecp256k1Signature2019)
        {
            _data.AddEcdsaSecp256k1Proof(signer.Sign, vm.Id, "authentication", publicKey, options.Challenge, options.Domain);
        }
        else
        {
            _data.AddECDSAProof(signer.Sign, vm.Id, "authentication", publicKey, options.Challenge, options.Domain);
        }
    }

    private static void RefuseReplaceProof(PresentationOptions options)
    {
        if (options.IsReplaceProof)
        {
            throw new InvalidOperationException(
                "WithReplaceProof does not apply to JSON-LD: proofs are appended to the proof set, not replaced; " +
                "build a new presentation without the proof to re-sign");
        }
    }

    internal PresentationData Data => _data;

    /// <summary>SHA-256 of the canonicalized document without its proof.</summary>
    public byte[] GetSigningInput() => _data.DocumentDigest();

    /// <summary>The 32-byte digest an external signer signs for <paramref name="proof"/> (do not hash it again).</summary>
    public byte[] CreateProofSigning(byte[] docHash, Proof proof) => SHA256.HashData(_data.ProofHashData(docHash, proof));

    /// <summary>
    /// Attaches a proof signed outside the SDK. With <see cref="PresentationOpts.WithVerifyProof"/> an
    /// ecdsa-rdfc-2019 proof is checked before it is attached. This call adds no @context.
    /// </summary>
    public void AddCustomProof(Proof proof, params PresentationOpt[] opts)
    {
        ArgumentNullException.ThrowIfNull(proof);
        var options = Presentation.GetOptions(opts);
        RefuseReplaceProof(options);

        if (proof is { Type: JsonMapType.DataIntegrityProof, Cryptosuite: JsonMapType.ECDSARDFC2019 }
            && proof.ProofValue?.StartsWith(JsonMapType.MultibaseBase58BtcPrefix, StringComparison.Ordinal) != true)
        {
            throw new ArgumentException("proofValue must be multibase base58btc (\"z\" prefix); hex proofs are no longer issued");
        }
        if (options.Challenge.Length > 0 || options.Domain.Length > 0 || options.VerificationMethodKey.Length > 0)
        {
            throw new InvalidOperationException(
                "WithChallenge / WithDomain / WithVerificationMethodKey cannot be applied by AddCustomProof: set proof.Challenge, proof.Domain and proof.VerificationMethod on the proof you sign");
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
    /// Verifies every proof (or the selected one), requires at least one of them to be signed by the holder, and
    /// requires every checked proof, the holder's included, to carry the expected challenge and domain.
    /// </summary>
    public void Verify(params PresentationOpt[] opts)
    {
        var options = Presentation.GetOptions(opts);
        options.IsVerifyProof = true;
        ExecuteOptions(options);
    }

    public object Serialize()
    {
        if (_data.GetValueOrDefault("proof") == null)
        {
            throw new InvalidOperationException("presentation must have proof before serialization");
        }
        return _data.ToMap();
    }

    public byte[] GetContents() => CredentialHelper.GoJson(CredentialHelper.Model(_data));

    public new string GetType() => "JSON";

    public object? ExtractField(string path) => CredentialHelper.ExtractField(_data, path);

    private void ExecuteOptions(PresentationOptions options)
    {
        if (options.IsValidateVC) PresentationHelper.VerifyCredentials(_data, options);
        if (options.IsCheckExpiration) Vcdm.CheckValidityPeriod(_data, "presentation", options.Leeway);
        if (!options.IsVerifyProof) return;

        var target = options.ProofVerificationMethod;
        if (!_data.VerifyProof(options.RequireResolver(), target))
        {
            throw new InvalidOperationException("invalid proof");
        }
        var proofs = _data.Proofs();
        // Only the first proof naming the target had its signature checked, so only it can be the holder's.
        RequireSignedByHolder(target.Length > 0 ? [proofs.First(p => p.VerificationMethod == target)] : proofs);
        // As Go: every proof naming the target must carry the expected values, not only the verified one.
        CheckChallengeAndDomain(
            target.Length > 0 ? proofs.Where(p => p.VerificationMethod == target).ToList() : proofs, options);
    }

    // Go's JSON-LD presentation Verify does not bind the signer to `holder` (forgery gap,
    // reference "do not copy"). Require it: one of the verified proofs must be the holder's.
    private void RequireSignedByHolder(List<Proof> proofs)
    {
        var holder = HolderDid()
            ?? throw new InvalidOperationException("presentation has no holder to bind the proof to");
        var signers = proofs.Select(_data.SignerDid).ToList();
        if (!signers.Contains(holder))
        {
            throw new InvalidOperationException(
                $"proof signer DID \"{string.Join(", ", signers)}\" does not match presentation holder \"{holder}\"");
        }
    }

    private static void CheckChallengeAndDomain(IEnumerable<Proof> proofs, PresentationOptions options)
    {
        if (options.RequireAudience && options.ExpectedDomain.Length == 0)
        {
            throw new InvalidOperationException(Presentation.ErrAudienceUnbound);
        }
        foreach (var proof in proofs)
        {
            if (options.ExpectedChallenge.Length > 0 && proof.Challenge != options.ExpectedChallenge)
            {
                throw new InvalidOperationException(
                    $"proof ({proof.VerificationMethod}): challenge \"{proof.Challenge}\" does not match expected \"{options.ExpectedChallenge}\"");
            }
            if (options.ExpectedDomain.Length > 0 && !proof.Domains().Contains(options.ExpectedDomain))
            {
                throw new InvalidOperationException(
                    $"proof ({proof.VerificationMethod}): domain \"{string.Join(", ", proof.Domains())}\" does not match expected \"{options.ExpectedDomain}\"");
            }
        }
    }

    private string? HolderDid() => JsonMapType.DidFromField(_data.GetValueOrDefault("holder"));
}
