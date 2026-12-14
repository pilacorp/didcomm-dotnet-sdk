using System.Globalization;
using System.Numerics;
using System.Text.Json;

namespace Pila.CredentialSdk.DidComm.Credential.DidV2.DidContract;

/// <summary>The chain reads a verifier needs (Go's <c>ChainClient</c>); implement it to plug in another client.</summary>
public interface IChainClient
{
    BigInteger ChainId();
    /// <summary>Throws when the node has no receipt for the hash.</summary>
    TransactionReceiptLike TransactionReceipt(string txHash);
    /// <summary>eth_call at the latest block.</summary>
    byte[] CallContract(string to, byte[] data);

    // Go hands each call the caller's ctx. A client written before these overloads gets the token checked once, before
    // the call; override them to stop a call in flight.
    BigInteger ChainId(CancellationToken ct) { ct.ThrowIfCancellationRequested(); return ChainId(); }
    TransactionReceiptLike TransactionReceipt(string txHash, CancellationToken ct) { ct.ThrowIfCancellationRequested(); return TransactionReceipt(txHash); }
    byte[] CallContract(string to, byte[] data, CancellationToken ct) { ct.ThrowIfCancellationRequested(); return CallContract(to, data); }
}

/// <summary>
/// The few JSON-RPC calls this SDK makes, as go-ethereum's ethclient sends them, over http(s), ws(s) or IPC. Every
/// failure (transport, RPC error, malformed result) throws.
/// </summary>
public sealed class EthRpcClient(string url) : IChainClient
{
    private const string ZeroAddress = "0x0000000000000000000000000000000000000000";

    // Each call has an overload taking the caller's token (Go's ctx). Without one a call ends at the HttpClient timeout
    // (100 s) over http, ws and IPC; with one, the token ends it sooner.
    public BigInteger ChainId() => ChainId(default);

    public BigInteger ChainId(CancellationToken ct) => Quantity(Call(ct, "eth_chainId"));

    public ulong PendingNonceAt(string address) => PendingNonceAt(address, default);

    public ulong PendingNonceAt(string address, CancellationToken ct) =>
        (ulong)Quantity(Call(ct, "eth_getTransactionCount", address, "pending"));

    public BigInteger SuggestGasPrice() => SuggestGasPrice(default);

    public BigInteger SuggestGasPrice(CancellationToken ct) => Quantity(Call(ct, "eth_gasPrice"));

    public ulong EstimateGas(string from, string to, BigInteger gasPrice, byte[] data) =>
        EstimateGas(from, to, gasPrice, data, default);

    public ulong EstimateGas(string from, string to, BigInteger gasPrice, byte[] data, CancellationToken ct) =>
        (ulong)Quantity(Call(ct, "eth_estimateGas",
            new { from, to, gasPrice = ToQuantity(gasPrice), value = "0x0", input = Hex.ToHex(data) }));

    public byte[] CallContract(string to, byte[] data) => CallContract(to, data, default);

    public byte[] CallContract(string to, byte[] data, CancellationToken ct) =>
        Data(Call(ct, "eth_call", new { from = ZeroAddress, input = Hex.ToHex(data), to }, "latest"));

    public TransactionReceiptLike TransactionReceipt(string txHash) => TransactionReceipt(txHash, default);

    public TransactionReceiptLike TransactionReceipt(string txHash, CancellationToken ct)
    {
        var r = Call(ct, "eth_getTransactionReceipt", txHash);
        if (r.ValueKind == JsonValueKind.Null) throw new InvalidOperationException("not found");
        var (success, logs) = ReceiptJson.Parse(r);
        return new TransactionReceiptLike
        {
            Status = success ? 1 : 0,
            Logs = logs.OfType<ReceiptJson.Log>()
                .Select(l => new ReceiptLog
                {
                    Address = l.Address,
                    Topics = l.Topics.Select(t => Hex.ToHex(t)).ToList(),
                    Data = Hex.ToHex(l.Data),
                    Index = l.Index
                })
                .ToList()
        };
    }

    private JsonElement Call(CancellationToken ct, string method, params object[] args)
    {
        var body = JsonSerializer.Serialize(new { jsonrpc = "2.0", id = 1, method, @params = args });
        // The public methods are synchronous, as the rest of this SDK's chain API is.
        using var reply = JsonDocument.Parse(JsonRpcTransport.SendAsync(url, body, ct).GetAwaiter().GetResult());
        if (reply.RootElement.TryGetProperty("error", out var error) && error.ValueKind != JsonValueKind.Null)
        {
            throw new InvalidOperationException($"{method}: {error.GetRawText()}");
        }
        return reply.RootElement.GetProperty("result").Clone();
    }

    private static string ToQuantity(BigInteger v) =>
        v.IsZero ? "0x0" : "0x" + v.ToString("x", CultureInfo.InvariantCulture).TrimStart('0');

    // go-ethereum's hexutil quantity: "0x", at least one digit, no leading zero.
    private static BigInteger Quantity(JsonElement e)
    {
        var s = e.ValueKind == JsonValueKind.String ? e.GetString()! : "";
        if (s.Length < 3 || !s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) || (s.Length > 3 && s[2] == '0')
            || !s.Skip(2).All(Uri.IsHexDigit))
        {
            throw new InvalidOperationException($"invalid hex quantity: {e.GetRawText()}");
        }
        return BigInteger.Parse("0" + s[2..], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
    }

    private static byte[] Data(JsonElement e)
    {
        // hexutil.Bytes takes 0x or 0X, and "" as no bytes; Hex.Decode strips only 0x, and would also strip a second one.
        if (e.ValueKind != JsonValueKind.String) throw new InvalidOperationException($"invalid hex data: {e.GetRawText()}");
        var s = e.GetString()!;
        if (s.Length == 0) return [];
        if (!s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) || s.Length % 2 == 1) throw new InvalidOperationException($"invalid hex data: {e.GetRawText()}");
        return Convert.FromHexString(s.AsSpan(2));
    }
}
