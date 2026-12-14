using System.Text.Json;
using Newtonsoft.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.Dto;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;

namespace Pila.CredentialSdk.DidComm.Credential.Common.JsonMap;

// ecdsa-sd-2023: base proof (issuer), derive (holder) and verification of either.
public partial class JsonMap
{
    /// <summary>Adds an ecdsa-sd-2023 base proof with a raw P-256 private-key hex.</summary>
    public void AddEcdsaSdBaseProof(string privateKeyHex, string verificationMethod, string proofPurpose,
        string[]? mandatoryPointers = null, ECPublicKeyParameters? vmPublicKey = null)
        => AddEcdsaSdBaseProof(digest => P256Signer.Sign(digest, privateKeyHex), verificationMethod, proofPurpose,
            mandatoryPointers, vmPublicKey);

    /// <summary>
    /// Adds an ecdsa-sd-2023 base proof. <paramref name="mandatoryPointers"/> are the claims a holder always
    /// discloses. The body is unchanged; a document that already carries a proof is refused.
    /// </summary>
    public void AddEcdsaSdBaseProof(Func<byte[], byte[]> sign, string verificationMethod, string proofPurpose,
        string[]? mandatoryPointers = null, ECPublicKeyParameters? vmPublicKey = null)
    {
        RequireSigningArguments(sign, verificationMethod, proofPurpose);
        // Any non-null member counts, an empty array included.
        if (TryGetValue(ProofField, out var existing) && existing is not (null or JsonElement { ValueKind: JsonValueKind.Null }))
        {
            throw new InvalidOperationException(
                "the document already carries a proof; an ecdsa-sd-2023 base proof replaces the proof set");
        }
        RestoringContextOnFailure(() =>
        {
            EnsureDataIntegrityContext();
            var proof = NewProof(DataIntegrityProof, verificationMethod, proofPurpose);
            proof.Cryptosuite = ECDSASD2023;
            proof.ProofValue = EcdsaSd.EcdsaSd.CreateBaseProof(BodyJObject(), ToJObject(ProofConfig(proof)),
                mandatoryPointers ?? [], sign, vmPublicKey);
            this[ProofField] = proof.ToMap();
        });
    }

    /// <summary>
    /// A new document revealing the mandatory claims plus <paramref name="selectivePointers"/>, with a derived
    /// proof. This one, which must carry the base proof first, is left unchanged.
    /// </summary>
    public JsonMap DeriveEcdsaSd(string[]? selectivePointers)
    {
        var proof = RawProofList().Count > 0 ? ParseRawToProof(RawProofList()[0]) : null;
        if (proof is not { Type: DataIntegrityProof, Cryptosuite: ECDSASD2023 })
        {
            throw new InvalidOperationException("credential has no ecdsa-sd-2023 proof to derive from");
        }
        var (reveal, proofValue) = EcdsaSd.EcdsaSd.DeriveProof(BodyJObject(), proof.ProofValue ?? "", selectivePointers ?? []);
        var result = DeepStack.For(reveal, () => System.Text.Json.JsonSerializer.Deserialize<JsonMap>(reveal.ToString(Formatting.None), GoShape.DeepJsonLd)!);
        proof.ProofValue = proofValue;
        result[ProofField] = proof.ToMap();
        return result;
    }

    private bool VerifyEcdsaSd(DidDocument doc, Proof proof)
    {
        var vm = FindVm(doc, proof.VerificationMethod);
        var publicKey = VerificationMethodMaterial.EcPublicKeyFromEntry(vm);
        // The configuration is the whole proof minus proofValue, as for ecdsa-rdfc-2019. Throws on failure.
        EcdsaSd.EcdsaSd.VerifyProof(BodyJObject(), ToJObject(ProofConfig(proof)), proof.ProofValue ?? "", publicKey);
        StrictPurposeCheck.Enforce(doc, vm, proof.ProofPurpose, proof.Created);
        return true;
    }
}
