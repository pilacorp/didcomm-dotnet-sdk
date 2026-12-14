using System.Globalization;
using System.Numerics;

namespace Pila.CredentialSdk.DidComm.Credential.DidV2;

public static class Hex
{
    public static string Normalize(string hex)
    {
        var s = hex.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? hex[2..] : hex;
        return s.ToLowerInvariant();
    }

    /// <summary>
    /// Go's <c>hex.DecodeString(strings.TrimPrefix(s, "0x"))</c>: only a lowercase "0x" is stripped and odd
    /// length is refused. Use it where Go decodes strictly (keys, hashes, signatures).
    /// </summary>
    public static byte[] Decode(string hex)
    {
        var s = hex.StartsWith("0x", StringComparison.Ordinal) ? hex[2..] : hex;
        // Go: "encoding/hex: odd length hex string", never the value: callers pass private keys.
        if (s.Length % 2 == 1) throw new FormatException("odd length hex string");
        return Convert.FromHexString(s);
    }

    /// <summary>
    /// go-ethereum's <c>common.FromHex</c>: strips 0x or 0X and left-pads odd length. Meant for addresses and
    /// big-integer hex (BigInteger.ToString(16) drops leading zeros); decode untrusted hex with <see cref="Decode"/>.
    /// </summary>
    public static byte[] ToBytes(string hex)
    {
        var s = Normalize(hex);
        if (s.Length % 2 == 1)
        {
            s = "0" + s;
        }
        return Convert.FromHexString(s);
    }

    public static string ToHex(byte[] bytes, bool prefix = true)
    {
        var h = Convert.ToHexString(bytes).ToLowerInvariant();
        return prefix ? "0x" + h : h;
    }

    public static byte[] Pad32(BigInteger value)
    {
        var raw = BigInteger.Abs(value).ToByteArray(isUnsigned: true, isBigEndian: true); // Go big.Int.Bytes()
        if (raw.Length > 32)
        {
            return raw[^32..];
        }
        var outBytes = new byte[32];
        Buffer.BlockCopy(raw, 0, outBytes, 32 - raw.Length, raw.Length);
        return outBytes;
    }

    public static byte[] Pad32(byte[] value)
    {
        if (value.Length == 32)
        {
            return value;
        }
        if (value.Length > 32)
        {
            return value[^32..];
        }
        var outBytes = new byte[32];
        Buffer.BlockCopy(value, 0, outBytes, 32 - value.Length, value.Length);
        return outBytes;
    }

    public static bool IsAddress(string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }
        var s = Normalize(value);
        return s.Length == 40 && s.All(Uri.IsHexDigit);
    }

    public static string ToAddress(string value)
    {
        var s = Normalize(value);
        if (s.Length > 40)
        {
            s = s[^40..];
        }
        return "0x" + s.PadLeft(40, '0');
    }
}
