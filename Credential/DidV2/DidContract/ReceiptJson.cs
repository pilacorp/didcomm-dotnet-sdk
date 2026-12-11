using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;

namespace Pila.CredentialSdk.DidComm.Credential.DidV2.DidContract;

/// <summary>
/// A node's eth_getTransactionReceipt result, refused exactly where go-ethereum's <c>types.Receipt</c> refuses
/// to unmarshal it (also fields the SDK never reads), so a damaged answer is an error and never a verdict.
/// </summary>
internal static class ReceiptJson
{
    internal sealed record Log(string Address, byte[][] Topics, byte[] Data, int Index);

    internal static (bool Success, List<Log?> Logs) Parse(JsonElement receipt)
    {
        foreach (var name in new[] { "type", "blobGasUsed", "transactionIndex" }) Number(receipt, name, 16);
        foreach (var name in new[] { "effectiveGasPrice", "blobGasPrice", "blockNumber" }) Number(receipt, name, 64);
        if (Number(receipt, "cumulativeGasUsed", 16) == null) throw Missing("cumulativeGasUsed");
        if (Number(receipt, "gasUsed", 16) == null) throw Missing("gasUsed");
        Data(Required(receipt, "logsBloom"), 256);
        Data(Required(receipt, "transactionHash"), 32);
        Optional(receipt, "blockHash", v => Data(v, 32));
        Optional(receipt, "contractAddress", v => Data(v, 20));
        Optional(receipt, "root", v => Data(v));

        var success = Number(receipt, "status", 16) is "1";
        var logs = Required(receipt, "logs").EnumerateArray()
            .Select(l => l.ValueKind == JsonValueKind.Null ? null : ParseLog(l))
            .ToList();
        return (success, logs);
    }

    private static Log ParseLog(JsonElement log)
    {
        foreach (var name in new[] { "blockNumber", "transactionIndex", "blockTimestamp" }) Number(log, name, 16);
        var index = Number(log, "logIndex", 16);
        Data(Required(log, "transactionHash"), 32);
        Optional(log, "blockHash", v => Data(v, 32));
        if (Member(log, "removed") is { ValueKind: not (JsonValueKind.True or JsonValueKind.False) })
        {
            throw new FormatException("removed is not a boolean");
        }
        return new Log(
            Hex.ToHex(Data(Required(log, "address"), 20)),
            Required(log, "topics").EnumerateArray().Select(t => Data(t, 32)).ToArray(),
            Data(Required(log, "data")),
            index is null or "" ? 0 : unchecked((int)Convert.ToUInt64(index, 16)));
    }

    // encoding/json matches member names ignoring case, the last match winning; null is the same as absent.
    private static JsonElement? Member(JsonElement obj, string name)
    {
        JsonElement? found = null;
        foreach (var p in obj.EnumerateObject())
        {
            if (GoShape.EqualFold(p.Name, name)) found = p.Value;
        }
        return found is { ValueKind: JsonValueKind.Null } ? null : found;
    }

    private static JsonElement Required(JsonElement obj, string name) => Member(obj, name) ?? throw Missing(name);

    private static FormatException Missing(string name) => new($"missing required field '{name}'");

    private static void Optional(JsonElement obj, string name, Action<JsonElement> check)
    {
        if (Member(obj, name) is { } value) check(value);
    }

    // hexutil quantity: "" is zero; else 0x plus at most maxDigits hex digits without a leading zero.
    // Returns the digits, or null when the member is absent.
    private static string? Number(JsonElement obj, string name, int maxDigits)
    {
        if (Member(obj, name) is not { } value) return null;
        var s = value.GetString()!;
        if (s.Length == 0) return "";
        if (s.Length < 3 || s.Length > maxDigits + 2 || !s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ||
            !s.Skip(2).All(Uri.IsHexDigit) || (s.Length > 3 && s[2] == '0'))
        {
            throw new FormatException($"invalid hex quantity in {name}: {s}");
        }
        return s[2..];
    }

    // hexutil bytes: a 0x-prefixed even-length string; "" is empty, which no fixed-size value can be.
    internal static byte[] Data(JsonElement value, int? length = null)
    {
        var s = value.GetString() ?? throw new FormatException("expected a hex string");
        if (s.Length != 0 && !s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            throw new FormatException("hex string without 0x prefix");
        }
        var bytes = s.Length == 0 ? [] : Convert.FromHexString(s.AsSpan(2));
        if (length != null && bytes.Length != length) throw new FormatException($"expected {length} bytes");
        return bytes;
    }
}
