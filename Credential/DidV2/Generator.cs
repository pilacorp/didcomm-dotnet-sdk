using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.DidV2.DidContract;

namespace Pila.CredentialSdk.DidComm.Credential.DidV2;

/// <summary>
/// Builds the document, issuer signature and signed raw registry transactions of a DID; nothing is sent.
/// RPC URL, chain id and registry are fixed at construction; per-call values for them are ignored.
/// </summary>
public sealed class DidGenerator
{
    private readonly DidConfig _base;
    private readonly DidRegistryContract _contract;

    public DidGenerator(params DidOption[] options)
    {
        _base = DidV2Config.Default();
        foreach (var opt in options) opt(_base);
        _contract = new DidRegistryContract(new DidContractConfig
        {
            RpcUrl = _base.Rpc,
            ContractAddress = _base.DidSmcAddr,
            ChainId = _base.ChainId
        });
    }

    /// <summary>A new key, its document and createDID transaction; the private key is in the result's Secret.</summary>
    public DidTxResult GenerateDid(byte didType, string hash, Dictionary<string, object>? metadata, params DidOption[] options)
    {
        var cfg = Resolve(options);
        var key = DidKeys.GenerateDualCurveKeyPair();
        List<DidOption> opts = [.. options, DidOptions.WithDidSigner(new DefaultDidSigner(key.PrivateKeyHex))];
        if (cfg.EnableP256Vm)
        {
            var did = DidIds.ToDid(cfg.Method, key.Address);
            opts.Add(DidOptions.WithVerificationMethods(
                DidV2Document.NewSpec(DidV2Document.NewP256MultikeyVm(did, "#key-2", key.P256PublicKeyXy!))));
        }
        var result = GenerateDidTx(didType, key.PublicKeyHex, hash, metadata, opts.ToArray());
        result.Secret = new DidSecret { PrivateKeyHex = key.PrivateKeyHex };
        return result;
    }

    /// <summary>The same for a public key the caller holds; needs an issuer signer and a DID signer.</summary>
    public DidTxResult GenerateDidTx(byte didType, string didPublicKeyHex, string hash, Dictionary<string, object>? metadata, params DidOption[] options)
    {
        var cfg = Resolve(options);
        if (cfg.IssuerSigner == null) throw new InvalidOperationException("issuer signer is required");
        var issuerAddr = cfg.IssuerSigner.GetAddress();
        var didAddr = EthCrypto.AddressFromPublicKeyHex(didPublicKeyHex);
        var issuerSig = GenerateIssuerSignature(didType, didAddr, issuerAddr, DidOptions.WithDidConfig(cfg));

        var did = DidIds.ToDid(cfg.Method, didAddr);
        DidDocument doc;
        try
        {
            doc = DidV2Document.GenerateDidDocument(didPublicKeyHex, did, hash, DidIds.ToDid(cfg.Method, issuerAddr),
                didType, metadata, cfg.ExtraVms.ToArray());
            DidV2Document.ValidateDidDocument(doc);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"invalid DID document: {e.Message}", e);
        }

        var tx = GenerateDidCreateTransaction(didType, DidV2Document.HashDidDocument(doc), didAddr, issuerAddr, issuerSig,
            DidOptions.WithDidConfig(cfg));
        return new DidTxResult { Did = did, Document = doc, Transaction = tx };
    }

    /// <summary>
    /// The issuer's capability signature. Pass WithCapId when a later transaction must match it: the random
    /// cap id used otherwise is not returned.
    /// </summary>
    public IssuerSignature GenerateIssuerSignature(byte didType, string didAddr, string issuerAddr, params DidOption[] options)
    {
        var cfg = Resolve(options);
        if (cfg.SyncEpoch) cfg.Epoch = _contract.GetCapabilityEpoch(issuerAddr, cfg.CancellationToken);
        return Issuer.GenerateIssueDidSignature(new IssueDidPayload
        {
            ContractAddress = _base.DidSmcAddr,
            IssuerAddress = issuerAddr,
            DidAddress = didAddr,
            DidType = didType,
            Epoch = cfg.Epoch,
            CapId = cfg.CapId
        }, cfg.IssuerSigner!);
    }

    public SignedTransaction GenerateDidCreateTransaction(byte didType, string docHash, string didAddr, string issuerAddr,
        IssuerSignature issuerSig, params DidOption[] options)
    {
        var cfg = Resolve(options);
        if (cfg.SyncNonce) cfg.Nonce = _contract.GetNonce(Hex.ToAddress(didAddr), cfg.CancellationToken);
        return _contract.CreateDidTx(new CreateDidRequest
        {
            IssuerAddress = issuerAddr,
            IssuerSig = issuerSig,
            DocHash = docHash,
            CapId = cfg.CapId,
            DidType = didType,
            Nonce = cfg.Nonce
        }, cfg.DidSigner!);
    }

    /// <summary>setDocumentHash, signed by the DID and authorised by the issuer signature (same cap id).</summary>
    public SignedTransaction GenerateSetDocumentHashTransaction(string docHash, string didAddr, IssuerSignature issuerSig,
        params DidOption[] options)
    {
        var cfg = Resolve(options);
        if (cfg.DidSigner == null) throw new InvalidOperationException("did signer is required");
        if (issuerSig == null) throw new InvalidOperationException("issuer signature is required");
        if (cfg.SyncNonce) cfg.Nonce = _contract.GetNonce(Hex.ToAddress(didAddr), cfg.CancellationToken);
        return _contract.SetDocumentHashTx(new SetDocumentHashRequest
        {
            DidAddress = didAddr,
            DocHash = docHash,
            CapId = cfg.CapId,
            IssuerSig = issuerSig,
            Nonce = cfg.Nonce
        }, cfg.DidSigner);
    }

    /// <summary>setDocumentHashByIssuer, signed by the issuer.</summary>
    public SignedTransaction GenerateSetDocumentHashByIssuerTransaction(string docHash, string didAddr, params DidOption[] options)
    {
        var cfg = Resolve(options);
        if (cfg.IssuerSigner == null) throw new InvalidOperationException("issuer signer is required");
        if (cfg.SyncNonce) cfg.Nonce = _contract.GetNonce(Hex.ToAddress(cfg.IssuerSigner.GetAddress()), cfg.CancellationToken);
        return _contract.SetDocumentHashByIssuerTx(
            new SetDocumentHashByIssuerRequest { DidAddress = didAddr, DocHash = docHash, Nonce = cfg.Nonce }, cfg.IssuerSigner);
    }

    private DidConfig Resolve(DidOption[] options)
    {
        var cfg = new DidConfig
        {
            Rpc = _base.Rpc,
            ChainId = _base.ChainId,
            DidSmcAddr = _base.DidSmcAddr,
            Method = _base.Method,
            IssuerSigner = _base.IssuerSigner,
            DidSigner = _base.DidSigner,
            Nonce = _base.Nonce,
            Epoch = _base.Epoch,
            CapId = _base.CapId,
            SyncEpoch = _base.SyncEpoch,
            SyncNonce = _base.SyncNonce,
            ExtraVms = [.. _base.ExtraVms],
            EnableP256Vm = _base.EnableP256Vm,
            CancellationToken = _base.CancellationToken
        };
        foreach (var opt in options) opt(cfg);
        if (string.IsNullOrEmpty(cfg.CapId)) cfg.CapId = Issuer.GenerateCapId();
        return cfg;
    }
}
