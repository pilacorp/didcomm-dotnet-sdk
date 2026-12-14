using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Asn1.Sec;
using Pila.CredentialSdk.DidComm.Credential.Did;
using Pila.CredentialSdk.DidComm.Credential.DidV2;
using Pila.CredentialSdk.DidComm.Credential.DidV2.DidContract;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using BcBigInt = Org.BouncyCastle.Math.BigInteger;

// Go's `did` module: the older, self-controlled DID registered with an ERC-1056 setAttribute transaction.
// Nothing is sent to the chain. For issuer-authorised DIDs use DidV2.
namespace Pila.CredentialSdk.DidComm.Credential.DidV1;

public static class DidV1Types
{
    public const string Item = "item";
    public const string People = "people";
    public const string Location = "location";
    public const string Activity = "activity";
}

/// <summary>
/// An unset field is empty, as in Go: <see cref="New"/> fills in the defaults, while a config handed to
/// <see cref="DidV1Generator"/> is used as is.
/// </summary>
public sealed class DidV1Config
{
    public const string DefaultRpc = "https://rpc-testnet.pila.vn";
    public const long DefaultChainId = 6789;
    public const string DefaultDidAddress = "0x0000000000000000000000000000000000018888";
    public const string DefaultMethod = "did:nda";

    public string Rpc { get; init; } = "";
    public long ChainId { get; init; }
    public string DidAddress { get; init; } = "";
    public string Method { get; init; } = "";

    public static DidV1Config New(DidV1Config? cfg = null) => new()
    {
        Rpc = string.IsNullOrEmpty(cfg?.Rpc) ? DefaultRpc : cfg.Rpc,
        ChainId = cfg is null or { ChainId: 0 } ? DefaultChainId : cfg.ChainId,
        DidAddress = string.IsNullOrEmpty(cfg?.DidAddress) ? DefaultDidAddress : cfg.DidAddress,
        Method = string.IsNullOrEmpty(cfg?.Method) ? DefaultMethod : cfg.Method
    };
}

public sealed class DidV1Generator(DidV1Config? config = null)
{
    private readonly DidV1Config _cfg = config ?? DidV1Config.New();

    /// <summary>A new key, its DID document and the unsent registration transaction.</summary>
    public DidTxResult GenerateDid(string type = "", string hash = "", IReadOnlyDictionary<string, object>? metadata = null)
    {
        var key = DidKeys.GenerateEcdsaKeyPair();
        var did = DidIds.ToDid(_cfg.Method, key.Address);
        var document = DidDocuments.BuildDidDocument(key.PublicKeyHex, did, type, metadata, hash);
        return new DidTxResult
        {
            Did = did,
            Secret = new DidSecret { PrivateKeyHex = key.PrivateKeyHex },
            Document = document,
            Transaction = Registry().GenerateSetAttributeTx(key.PrivateKeyHex, key.Address, type)
        };
    }

    /// <summary>Rebuilds the registration transaction (the same bytes) from the key and metadata["type"].</summary>
    public SignedTransaction ReGenerateDidTx(string privateKeyHex, IReadOnlyDictionary<string, object>? metadata)
    {
        string address;
        try { address = EthCrypto.AddressFromPrivateKey(EthereumDidRegistry.ParsePrivateKey(privateKeyHex)); }
        catch (ArgumentException e) { throw new ArgumentException($"failed to parse private key: {e.Message}", e); }
        if (metadata == null || !metadata.TryGetValue("type", out var type)
            || type is "" || type is JsonElement { ValueKind: JsonValueKind.String } s && s.GetString() == "")
        {
            throw new InvalidOperationException("did type is required");
        }
        return Registry().GenerateSetAttributeTx(privateKeyHex, address, Stringify(type));
    }

    /// <summary><paramref name="length"/> random bytes as lowercase hex, without "0x".</summary>
    public static string RandomHex(int length) => Hex.ToHex(RandomNumberGenerator.GetBytes(length), prefix: false);

    private EthereumDidRegistry Registry() => new(_cfg.Rpc, _cfg.DidAddress, _cfg.ChainId);

    // Go's fmt "%v" of the value a metadata map decoded from JSON holds (numbers there are float64).
    private static string Stringify(object? value) => value switch
    {
        string s => s,
        sbyte or byte or short or ushort or int or uint => value.ToString()!,
        // Newtonsoft reads a JSON integer as long or BigInteger; Go's decoder reads it as float64 ("1e+06").
        long l => CredentialHelper.GoFormatFloat(l),
        ulong u => CredentialHelper.GoFormatFloat(u),
        BigInteger b => CredentialHelper.GoFormatFloat((double)b),
        JsonElement e => Format(e),
        // System.Text.Json cannot serialise Newtonsoft tokens.
        Newtonsoft.Json.Linq.JToken t => Format(JsonDocument.Parse(t.ToString(Newtonsoft.Json.Formatting.None)).RootElement),
        _ => Format(JsonSerializer.SerializeToElement(value))
    };

    private static string Format(JsonElement e) => e.ValueKind switch
    {
        JsonValueKind.String => e.GetString()!,
        JsonValueKind.Number => CredentialHelper.GoFormatFloat(e.GetDouble()),
        JsonValueKind.True => "true",
        JsonValueKind.False => "false",
        JsonValueKind.Array => "[" + string.Join(' ', e.EnumerateArray().Select(Format)) + "]",
        JsonValueKind.Object => "map[" + string.Join(' ', e.EnumerateObject()
            .OrderBy(p => p.Name, StringComparer.Ordinal).Select(p => p.Name + ":" + Format(p.Value))) + "]",
        _ => "<nil>"
    };
}

/// <summary>Builds the registry's setAttribute(identity, "type", value, 86400) transaction.</summary>
public sealed class EthereumDidRegistry
{
    public const string AttributeName = "type";
    public const int MaxAttributeNameLength = 32;
    public const ulong AttributeValiditySeconds = 86400;
    private const ulong GasLimit = 80000;

    private readonly string _rpcUrl;
    private readonly string _contract;
    private readonly long _chainId;

    public EthereumDidRegistry(string rpcUrl, string didAddress, long chainId)
    {
        if (string.IsNullOrEmpty(didAddress)) throw new InvalidOperationException("invalid configuration: RPC URL or DID address missing");
        _rpcUrl = rpcUrl;
        _contract = HexToAddress(didAddress);
        _chainId = chainId;
    }

    /// <summary>Offline: nonce 0, gas price 0, gas 80000.</summary>
    public SignedTransaction GenerateSetAttributeTx(string privateKeyHex, string address, string value)
    {
        var signer = Signer(privateKeyHex);
        return Sign(CallData(address, value), 0, 0, GasLimit, signer);
    }

    /// <summary>
    /// The same call for the key's own address with the pending nonce, gas price and gas estimate of the
    /// node. (Go means to do this but panics: its bound contract cannot estimate gas.)
    /// </summary>
    public SignedTransaction ReGenerateSetAttributeTx(string privateKeyHex, string value) =>
        ReGenerateSetAttributeTx(privateKeyHex, value, default);

    /// <summary>As above; <paramref name="ct"/> ends the node reads (Go's ctx).</summary>
    public SignedTransaction ReGenerateSetAttributeTx(string privateKeyHex, string value, CancellationToken ct)
    {
        var signer = Signer(privateKeyHex);
        var from = signer.GetAddress();
        var data = CallData(from, value);
        var rpc = new EthRpcClient(_rpcUrl);
        var nonce = rpc.PendingNonceAt(from, ct);
        var gasPrice = rpc.SuggestGasPrice(ct);
        return Sign(data, nonce, gasPrice, rpc.EstimateGas(from, _contract, gasPrice, data, ct), signer);
    }

    /// <summary>The 32 bytes of a secp256k1 key in hex, "0x" optional, 0 &lt; d &lt; n.</summary>
    public static byte[] ParsePrivateKey(string key)
    {
        var hex = key.StartsWith("0x", StringComparison.Ordinal) ? key[2..] : key;
        if (hex.Length == 0 || hex.Length % 2 != 0) throw new ArgumentException("invalid private key: empty or odd length");
        byte[] d;
        try { d = Convert.FromHexString(hex); }
        catch (FormatException e) { throw new ArgumentException($"failed to parse private key: {e.Message}", e); }
        var k = new BcBigInt(1, d);
        if (d.Length != 32 || k.SignValue == 0 || k.CompareTo(SecNamedCurves.GetByName("secp256k1").N) >= 0)
        {
            throw new ArgumentException("failed to parse private key: want 32 bytes with 0 < d < n");
        }
        return d;
    }

    /// <summary>
    /// Validates and converts the setAttribute arguments. Like Go, a malformed address is not refused but
    /// converted (go-ethereum's HexToAddress).
    /// </summary>
    public static (string Identity, byte[] Name, byte[] Value, ulong Validity) PrepareAttributeInputs(string address, string name, string value)
    {
        if (string.IsNullOrEmpty(address)) throw new InvalidOperationException("identity is empty");
        if (string.IsNullOrEmpty(name)) throw new InvalidOperationException("name is empty");
        var utf8 = Encoding.UTF8.GetBytes(name);
        if (utf8.Length > MaxAttributeNameLength) throw new InvalidOperationException($"name exceeds {MaxAttributeNameLength} bytes");
        var name32 = new byte[32];
        utf8.CopyTo(name32, 0);
        var identity = HexToAddress(address.StartsWith("0x", StringComparison.Ordinal) ? address[2..] : address);
        return (identity, name32, Encoding.UTF8.GetBytes(value), AttributeValiditySeconds);
    }

    private static DefaultDidSigner Signer(string privateKeyHex) => new(Hex.ToHex(ParsePrivateKey(privateKeyHex)));

    private static byte[] CallData(string address, string value)
    {
        var (identity, name, bytes, validity) = PrepareAttributeInputs(address, AttributeName, value);
        var padded = new byte[(bytes.Length + 31) / 32 * 32];
        bytes.CopyTo(padded, 0);
        return AbiCodec.EncodeFunction("setAttribute(address,bytes32,bytes,uint256)",
            AbiValue.Address(identity),
            AbiValue.Bytes32(name),
            new AbiValue(true, EthCrypto.Concat(AbiCodec.PadUint((ulong)bytes.Length), padded)),
            new AbiValue(false, AbiCodec.PadUint(validity)));
    }

    private SignedTransaction Sign(byte[] data, ulong nonce, BigInteger gasPrice, ulong gasLimit, IDidSigner signer)
    {
        // As Go, a chain id of 0 or below is signed too (go-ethereum's EIP155Signer, see LegacyTx); no node accepts it.
        var (txHex, txHash) = LegacyTx.Sign(_contract, nonce, gasPrice, gasLimit, data, _chainId, signer);
        return new SignedTransaction { TxHex = txHex, TxHash = txHash };
    }

    // go-ethereum's common.HexToAddress: an optional 0x/0X, an odd length padded, decoding stops at the first
    // bad pair, then the last 20 bytes (left padded).
    private static string HexToAddress(string s)
    {
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) s = s[2..];
        if (s.Length % 2 == 1) s = "0" + s;
        var n = 0;
        while (n < s.Length && Uri.IsHexDigit(s[n]) && Uri.IsHexDigit(s[n + 1])) n += 2;
        return Hex.ToAddress(s[..n].ToLowerInvariant());
    }
}

/// <summary>Go's <c>blockchain.HardhatArtifact</c>: the shape of the compiled-contract file the ABI comes in.</summary>
public sealed record HardhatArtifact(
    [property: System.Text.Json.Serialization.JsonPropertyName("_format")] string? Format,
    [property: System.Text.Json.Serialization.JsonPropertyName("contractName")] string? ContractName,
    [property: System.Text.Json.Serialization.JsonPropertyName("sourceName")] string? SourceName,
    [property: System.Text.Json.Serialization.JsonPropertyName("abi")] System.Text.Json.JsonElement Abi);
