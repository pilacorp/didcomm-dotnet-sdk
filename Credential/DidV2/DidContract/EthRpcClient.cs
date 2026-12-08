using System.Globalization;
using System.Numerics;
using System.Text;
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
}

/// <summary>
/// The few JSON-RPC calls this SDK makes, as go-ethereum's ethclient sends them. HTTP(S) only. Every
/// failure (transport, RPC error, malformed result) throws.
/// </summary>
public sealed class EthRpcClient(string url) : IChainClient
{
    private const string ZeroAddress = "0x0000000000000000000000000000000000000000";
    private static readonly HttpClient Http = new();

    public BigInteger ChainId() => Quantity(Call("eth_chainId"));

    public ulong PendingNonceAt(string address) => (ulong)Quantity(Call("eth_getTransactionCount", address, "pending"));

    public BigInteger SuggestGasPrice() => Quantity(Call("eth_gasPrice"));

    public ulong EstimateGas(string from, string to, BigInteger gasPrice, byte[] data) =>
        (ulong)Quantity(Call("eth_estimateGas",
            new { from, to, gasPrice = ToQuantity(gasPrice), value = "0x0", input = Hex.ToHex(data) }));

    public byte[] CallContract(string to, byte[] data) =>
        Data(Call("eth_call", new { from = ZeroAddress, input = Hex.ToHex(data), to }, "latest"));

    public TransactionReceiptLike TransactionReceipt(string txHash)
    {
        var r = Call("eth_getTransactionReceipt", txHash);
        if (r.ValueKind == JsonValueKind.Null) throw new InvalidOperationException("not found");
        return new TransactionReceiptLike
        {
            Status = r.TryGetProperty("status", out var status) ? (long)Quantity(status) : 0,
            Logs = r.GetProperty("logs").EnumerateArray()
                .Where(l => l.ValueKind != JsonValueKind.Null)
                .Select(l => new ReceiptLog
                {
                    Address = l.GetProperty("address").GetString()!,
                    Topics = l.GetProperty("topics").EnumerateArray().Select(t => t.GetString()!).ToList(),
                    Data = l.GetProperty("data").GetString()!,
                    Index = l.TryGetProperty("logIndex", out var i) ? (int)Quantity(i) : 0
                })
                .ToList()
        };
    }

    private JsonElement Call(string method, params object[] args)
    {
        var body = JsonSerializer.Serialize(new { jsonrpc = "2.0", id = 1, method, @params = args });
        using var request = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new StringContent(body, Encoding.UTF8, "application/json")
        };
        using var response = Http.Send(request);
        response.EnsureSuccessStatusCode();
        using var reply = JsonDocument.Parse(response.Content.ReadAsStream());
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
        if (s.Length < 3 || !s.StartsWith("0x", StringComparison.Ordinal) || (s.Length > 3 && s[2] == '0')
            || !s.Skip(2).All(Uri.IsHexDigit))
        {
            throw new InvalidOperationException($"invalid hex quantity: {e.GetRawText()}");
        }
        return BigInteger.Parse("0" + s[2..], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
    }

    private static byte[] Data(JsonElement e)
    {
        var s = e.ValueKind == JsonValueKind.String ? e.GetString()! : "";
        if (!s.StartsWith("0x", StringComparison.Ordinal)) throw new InvalidOperationException($"invalid hex data: {e.GetRawText()}");
        return Hex.Decode(s);
    }
}
