using Pila.CredentialSdk.DidComm.Credential.Common.Signers;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;

namespace Pila.CredentialSdk.DidComm.Credential.Vc;

/// <summary>
/// JSON-LD credential signed with ecdsa-sd-2023 (Go vc.ECDSASDCredential). Issuers sign a base proof; holders
/// <see cref="Derive"/> a reduced credential.
/// </summary>
public class EcdsaSdCredential : ICredential
{
    private readonly JsonCredential _base;

    private EcdsaSdCredential(JsonCredential credential) => _base = credential;

    public static EcdsaSdCredential NewEcdsaSdCredential(CredentialContents vcc, params CredentialOpt[] opts) =>
        new(JsonCredential.NewJsonCredential(vcc, opts));

    /// <summary>Parses a JSON-LD document to sign (issuer) or an issued base credential to derive from (holder).</summary>
    public static EcdsaSdCredential ParseEcdsaSdCredential(byte[] rawJson, params CredentialOpt[] opts) =>
        new(JsonCredential.ParseJsonCredential(rawJson, opts));

    /// <summary>
    /// Adds the base proof. <paramref name="mandatoryPaths"/> are always disclosed; every other claim becomes
    /// selectively disclosable. A path is a JSON Pointer ("/credentialSubject/name") or a dot path. The
    /// verification method must hold a P-256 key.
    /// </summary>
    public void AddProofByProvider(ISignerProvider signer, string[]? mandatoryPaths, params CredentialOpt[] opts)
    {
        ArgumentNullException.ThrowIfNull(signer);
        var options = _base.PrepareSigning(opts);
        var (vm, kind) = _base.ResolveSigningMethod(options);
        if (kind != VerificationMethodKeyKind.P256)
        {
            throw new InvalidOperationException($"unsupported key kind {kind} for ecdsa-sd-2023 credential");
        }
        _base.Data.AddEcdsaSdBaseProof(signer.Sign, vm.Id, "assertionMethod", DotPathsToPointers(mandatoryPaths),
            VerificationMethodMaterial.EcPublicKeyForKind(vm, kind));
    }

    /// <summary>
    /// A new credential revealing the mandatory claims plus <paramref name="selectivePaths"/>. This one is unchanged;
    /// the result cannot be derived again.
    /// </summary>
    public JsonCredential Derive(string[]? selectivePaths)
    {
        var derived = _base.Data.DeriveEcdsaSd(DotPathsToPointers(selectivePaths));
        return new JsonCredential(CredentialHelper.ToData(
            (Dictionary<string, object?>)CredentialHelper.Model(derived)!));
    }

    public void Verify(params CredentialOpt[] opts) => _base.Verify(opts);

    public object Serialize() => _base.Serialize();

    public string Hash() => _base.Hash();

    public byte[] GetContents() => _base.GetContents();

    public new string GetType() => _base.GetType();

    public object? ExtractField(string path) => _base.ExtractField(path);

    // A path starting with "/" is already a pointer; anything else is split on "." with "~" and "/" escaped.
    internal static string[] DotPathsToPointers(string[]? paths) => (paths ?? [])
        .Where(p => !string.IsNullOrEmpty(p))
        .Select(p => p.StartsWith('/')
            ? p
            : string.Concat(p.Split('.').Select(s => "/" + s.Replace("~", "~0").Replace("/", "~1"))))
        .ToArray();
}
