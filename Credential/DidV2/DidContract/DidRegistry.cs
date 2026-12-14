using System.Numerics;
using System.Reflection;
using System.Text;

namespace Pila.CredentialSdk.DidComm.Credential.DidV2.DidContract;

public sealed class DidContractConfig
{
    public string RpcUrl { get; set; } = "";
    public string ContractAddress { get; set; } = "";
    public long ChainId { get; set; }
    public BigInteger? GasPrice { get; set; }
    public ulong GasLimit { get; set; } = 200_000;
}

public sealed class CreateDidRequest
{
    public string IssuerAddress { get; set; } = "";
    public IssuerSignature? IssuerSig { get; set; }
    public string DocHash { get; set; } = "";
    public string CapId { get; set; } = "";
    public byte DidType { get; set; }
    public ulong Nonce { get; set; }
}

public sealed class SetDocumentHashRequest
{
    public string DidAddress { get; set; } = "";
    public string DocHash { get; set; } = "";
    public string CapId { get; set; } = "";
    public IssuerSignature? IssuerSig { get; set; }
    public ulong Nonce { get; set; }
}

public sealed class SetDocumentHashByIssuerRequest
{
    public string DidAddress { get; set; } = "";
    public string DocHash { get; set; } = "";
    public ulong Nonce { get; set; }
}

public sealed class WriterAnchor
{
    public string Writer { get; set; } = "";
    public string Did { get; set; } = "";
    public BigInteger TreeIndex { get; set; }
    public string Root { get; set; } = "";
}

public sealed class ReceiptLog
{
    public string Address { get; set; } = "";
    public List<string> Topics { get; set; } = [];
    public string Data { get; set; } = "";
    public int Index { get; set; }
}

public sealed class TransactionReceiptLike
{
    public long Status { get; set; }
    public List<ReceiptLog> Logs { get; set; } = [];
}

public static class DidRegistry
{
    public const ulong DefaultGasLimit = 200000;
    public static string SubtreeWriterRole => EthCrypto.Keccak256Hex(Encoding.UTF8.GetBytes("SUBTREE_WRITER_ROLE"));

    public static string WriterAnchorTopic0() =>
        EthCrypto.Keccak256Hex(Encoding.UTF8.GetBytes("BatchSubtreesAnchoredByWriter(address,address[],uint256[],bytes32[])"));

    public static string HasRoleSelector() => "0x" + AbiCodec.Selector("hasRole(bytes32,address)");
    public static string CreateDidSelector() => "0x" + AbiCodec.Selector("createDID(address,uint8,bytes32,bytes32,uint8,bytes32,bytes32)");

    public static byte[] LoadAbiJson()
    {
        var asm = Assembly.GetExecutingAssembly();
        var name = asm.GetManifestResourceNames().First(n => n.EndsWith("did_registry_smc_abi.json", StringComparison.Ordinal));
        using var stream = asm.GetManifestResourceStream(name)!;
        using var reader = new StreamReader(stream);
        return Encoding.UTF8.GetBytes(reader.ReadToEnd());
    }

    public static ReceiptLog EncodeWriterAnchorLog(string emitter, string writer, string[] dids, BigInteger[] treeIndexes, string[] roots, int index = 0)
    {
        var data = AbiCodec.Encode(
            AbiValue.AddressArray(dids),
            AbiValue.UintArray(treeIndexes),
            AbiValue.Bytes32Array(roots));
        return new ReceiptLog
        {
            Address = emitter,
            Topics = [WriterAnchorTopic0(), Hex.ToHex(Hex.Pad32(Hex.ToBytes(Hex.ToAddress(writer))))],
            Data = Hex.ToHex(data),
            Index = index
        };
    }

    public static List<WriterAnchor> DecodeWriterAnchors(TransactionReceiptLike? receipt, string registry)
    {
        if (receipt == null) throw new InvalidOperationException("didcontract: receipt is nil");
        if (string.IsNullOrEmpty(registry) || Hex.ToAddress(registry) == "0x0000000000000000000000000000000000000000")
        {
            throw new InvalidOperationException("didcontract: registry address is zero");
        }
        var eventId = WriterAnchorTopic0();
        var registryAddr = Hex.ToAddress(registry);
        var anchors = new List<WriterAnchor>();
        foreach (var log in receipt.Logs)
        {
            if (log == null || Hex.ToAddress(log.Address) != registryAddr) continue;
            if (log.Topics.Count == 0 || !string.Equals(log.Topics[0], eventId, StringComparison.OrdinalIgnoreCase)) continue;
            if (log.Topics.Count != 2) throw new InvalidOperationException($"BatchSubtreesAnchoredByWriter has {log.Topics.Count} topics, want 2");
            var (dids, indexes, roots) = AbiCodec.DecodeWriterData(Hex.ToBytes(log.Data));
            if (dids.Count != indexes.Count || dids.Count != roots.Count)
            {
                throw new InvalidOperationException($"BatchSubtreesAnchoredByWriter arrays have lengths {dids.Count}, {indexes.Count} and {roots.Count}");
            }
            var writer = Hex.ToAddress(log.Topics[1]);
            for (var i = 0; i < dids.Count; i++)
            {
                anchors.Add(new WriterAnchor
                {
                    Writer = writer,
                    Did = dids[i],
                    TreeIndex = indexes[i],
                    Root = roots[i].ToLowerInvariant()
                });
            }
        }
        return anchors;
    }

    /// <summary>Whether <paramref name="account"/> holds <paramref name="role"/> now (latest block).</summary>
    public static bool HasRole(IChainClient caller, string registry, string role, string account) =>
        HasRole(caller, registry, role, account, default);

    /// <summary>As above; <paramref name="ct"/> ends the call (Go's ctx).</summary>
    public static bool HasRole(IChainClient caller, string registry, string role, string account, CancellationToken ct)
    {
        var data = AbiCodec.EncodeFunction("hasRole(bytes32,address)", AbiValue.Bytes32(Hex.Decode(role)), AbiValue.Address(account));
        var output = caller.CallContract(Hex.ToAddress(registry), data, ct);
        if (output.Length != 32) throw new InvalidOperationException($"didcontract: hasRole returned {output.Length} bytes, want 32");
        if (output.AsSpan(0, 31).IndexOfAnyExcept((byte)0) >= 0 || output[31] > 1)
        {
            throw new InvalidOperationException("didcontract: hasRole did not return a bool");
        }
        return output[31] == 1;
    }

    public static byte[] EncodeCreateDid(CreateDidRequest req)
    {
        if (req == null) throw new InvalidOperationException("CreateDIDRequest is required");
        if (!Hex.IsAddress(req.IssuerAddress)) throw Invalid($"invalid issuer address: {req.IssuerAddress}");
        var sig = Required(req.IssuerSig);
        var docHash = Bytes32(req.DocHash, "docHash");
        var capId = Bytes32(req.CapId, "capID");
        return AbiCodec.EncodeFunction("createDID(address,uint8,bytes32,bytes32,uint8,bytes32,bytes32)",
            AbiValue.Address(req.IssuerAddress),
            AbiValue.Uint8(req.DidType),
            AbiValue.Bytes32(docHash),
            AbiValue.Bytes32(capId),
            AbiValue.Uint8(LowByte(sig.V)),
            AbiValue.Bytes32(Hex.Pad32(sig.R)),
            AbiValue.Bytes32(Hex.Pad32(sig.S)));
    }

    // Go passes the DID address where the ABI names the argument "signer"; kept, as the chain sees Go's bytes.
    public static byte[] EncodeSetDocumentHash(SetDocumentHashRequest req)
    {
        if (req == null) throw new InvalidOperationException("SetDocumentHashRequest is required");
        if (!Hex.IsAddress(req.DidAddress)) throw Invalid($"invalid did address: {req.DidAddress}");
        var sig = Required(req.IssuerSig);
        var docHash = Bytes32(req.DocHash, "docHash");
        var capId = Bytes32(req.CapId, "capID");
        return AbiCodec.EncodeFunction("setDocumentHash(address,bytes32,bytes32,uint8,bytes32,bytes32)",
            AbiValue.Address(req.DidAddress),
            AbiValue.Bytes32(docHash),
            AbiValue.Bytes32(capId),
            AbiValue.Uint8(LowByte(sig.V)),
            AbiValue.Bytes32(Hex.Pad32(sig.R)),
            AbiValue.Bytes32(Hex.Pad32(sig.S)));
    }

    public static byte[] EncodeSetDocumentHashByIssuer(SetDocumentHashByIssuerRequest req)
    {
        if (req == null) throw new InvalidOperationException("SetDocumentHashByIssuerRequest is required");
        if (!Hex.IsAddress(req.DidAddress)) throw Invalid($"invalid did address: {req.DidAddress}");
        return AbiCodec.EncodeFunction("setDocumentHashByIssuer(address,bytes32)",
            AbiValue.Address(req.DidAddress),
            AbiValue.Bytes32(Bytes32(req.DocHash, "docHash")));
    }

    private static InvalidOperationException Invalid(string detail) => new("invalid request: " + detail);

    // Go uint8(V.Uint64()): the low byte of the magnitude.
    private static byte LowByte(System.Numerics.BigInteger v) => (byte)(System.Numerics.BigInteger.Abs(v) & 0xff);

    private static IssuerSignature Required(IssuerSignature? sig) => sig ?? throw Invalid("issuer signature V, R, S are required");

    private static byte[] Bytes32(string value, string name)
    {
        var length = value.StartsWith("0x", StringComparison.Ordinal) ? value.Length - 2 : value.Length;
        if (length != 64) throw Invalid($"invalid {name} length: expected 64 hex chars (32 bytes), got {length}");
        try { return Hex.Decode(value); }
        catch (FormatException e) { throw new InvalidOperationException($"invalid {name}: {e.Message}", e); }
    }
}

public sealed class DidRegistryContract
{
    private readonly DidContractConfig _cfg;
    private readonly EthRpcClient? _rpc;

    public DidRegistryContract(DidContractConfig cfg)
    {
        if (!Hex.IsAddress(cfg.ContractAddress)) throw new InvalidOperationException("contract address is required");
        if (cfg.ChainId <= 0) throw new InvalidOperationException("chain ID must be greater than 0, it's required");
        if (cfg.GasLimit == 0) cfg.GasLimit = DidRegistry.DefaultGasLimit;
        _cfg = cfg;
        // An unusable URL is no error here: transactions are built offline, only the reads need a node. As Go's
        // ethclient.Dial: http(s), ws(s) and IPC; an empty URL is none.
        if (!string.IsNullOrEmpty(cfg.RpcUrl) && JsonRpcTransport.Supports(cfg.RpcUrl))
        {
            _rpc = new EthRpcClient(cfg.RpcUrl);
        }
    }

    /// <summary>getCapabilityEpoch(issuer) on the registry.</summary>
    public ulong GetCapabilityEpoch(string signerAddr) => GetCapabilityEpoch(signerAddr, default);

    /// <summary>As above; <paramref name="ct"/> ends the call (Go's ctx), else it ends at the 100 s deadline.</summary>
    public ulong GetCapabilityEpoch(string signerAddr, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(signerAddr)) throw new InvalidOperationException("signer address is required");
        var data = AbiCodec.EncodeFunction("getCapabilityEpoch(address)", AbiValue.Address(signerAddr));
        var output = Rpc().CallContract(Hex.ToAddress(_cfg.ContractAddress), data, ct);
        if (output.Length == 0) throw new InvalidOperationException("contract call failed: contract returned no data");
        if (output.Length % 32 != 0) throw new InvalidOperationException($"contract call failed: improperly formatted output of {output.Length} bytes");
        var epoch = new BigInteger(output.AsSpan(0, 32), isUnsigned: true, isBigEndian: true);
        return epoch <= ulong.MaxValue ? (ulong)epoch : throw new InvalidOperationException("contract call failed: epoch exceeds uint64");
    }

    /// <summary>The pending nonce of <paramref name="address"/>.</summary>
    public ulong GetNonce(string address) => GetNonce(address, default);

    /// <summary>As above; <paramref name="ct"/> ends the call (Go's ctx).</summary>
    public ulong GetNonce(string address, CancellationToken ct) => Rpc().PendingNonceAt(address, ct);

    private EthRpcClient Rpc() =>
        _rpc ?? throw new InvalidOperationException("RPC client is not initialized, please check RPC URL and try again");

    public SignedTransaction CreateDidTx(CreateDidRequest req, IDidSigner txSigner)
    {
        RequireSigner(txSigner);
        return SignLegacy(DidRegistry.EncodeCreateDid(req), req.Nonce, txSigner);
    }

    public SignedTransaction SetDocumentHashTx(SetDocumentHashRequest req, IDidSigner txSigner)
    {
        RequireSigner(txSigner);
        return SignLegacy(DidRegistry.EncodeSetDocumentHash(req), req.Nonce, txSigner);
    }

    public SignedTransaction SetDocumentHashByIssuerTx(SetDocumentHashByIssuerRequest req, IDidSigner txSigner)
    {
        RequireSigner(txSigner);
        return SignLegacy(DidRegistry.EncodeSetDocumentHashByIssuer(req), req.Nonce, txSigner);
    }

    private static void RequireSigner(IDidSigner txSigner)
    {
        if (txSigner == null) throw new InvalidOperationException("tx signer is required");
    }

    private SignedTransaction SignLegacy(byte[] data, ulong nonce, IDidSigner signer)
    {
        var (txHex, txHash) = LegacyTx.Sign(
            Hex.ToAddress(_cfg.ContractAddress),
            nonce,
            _cfg.GasPrice ?? 0,
            _cfg.GasLimit,
            data,
            _cfg.ChainId,
            signer);
        return new SignedTransaction { TxHex = txHex, TxHash = txHash };
    }
}
