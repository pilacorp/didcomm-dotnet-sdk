using System.Buffers.Binary;
using System.IO.Compression;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Compression;

/// <summary>
/// GZIP plus base64, Go credential/common/util/compress.go. Compressed bytes differ between libraries; only the
/// decompressed bytes must match.
/// </summary>
public static class Gzip
{
    // GZipStream writes nothing at all for empty input, which no gzip reader accepts; this is Go's empty member.
    private static readonly byte[] EmptyMember = Convert.FromHexString("1f8b08000000000000ff010000ffff0000000000000000");

    private static readonly uint[] CrcTable = Enumerable.Range(0, 256).Select(n =>
    {
        var c = (uint)n;
        for (var k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xedb88320 ^ (c >> 1) : c >> 1;
        return c;
    }).ToArray();

    public static byte[] Compress(byte[] data)
    {
        if (data.Length == 0) return (byte[])EmptyMember.Clone();
        using var output = new MemoryStream();
        using (var gz = new GZipStream(output, CompressionLevel.SmallestSize, leaveOpen: true))
        {
            gz.Write(data, 0, data.Length);
        }
        return output.ToArray();
    }

    /// <summary>Inflates, refusing empty, truncated or non-gzip input and output past <paramref name="maxBytes"/>.</summary>
    public static byte[] Decompress(byte[] data, int maxBytes = int.MaxValue)
    {
        using var output = new MemoryStream();
        using (var gz = new GZipStream(new MemoryStream(data), CompressionMode.Decompress))
        {
            var buffer = new byte[8192];
            int read;
            while ((read = gz.Read(buffer, 0, buffer.Length)) > 0)
            {
                if (output.Length + read > maxBytes)
                {
                    throw new InvalidDataException($"gzip data inflates past {maxBytes} bytes");
                }
                output.Write(buffer, 0, read);
            }
        }
        var result = output.ToArray();

        // GZipStream accepts a stream cut short without a word, so check the final member's CRC-32 and length.
        if (data.Length < 18 || data[0] != 0x1f || data[1] != 0x8b)
        {
            throw new InvalidDataException("invalid or truncated gzip data");
        }
        var length = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(data.Length - 4));
        if (length > result.Length
            || Crc32(result.AsSpan(result.Length - (int)length)) != BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(data.Length - 8)))
        {
            throw new InvalidDataException("invalid or truncated gzip data");
        }
        return result;
    }

    public static string CompressToBase64(byte[] data) => Convert.ToBase64String(Compress(data));

    public static byte[] DecompressFromBase64(string data)
    {
        // Go's StdEncoding skips line breaks only; Convert also skips spaces and tabs.
        if (data.AsSpan().IndexOfAny(' ', '\t') >= 0) throw new FormatException("illegal base64 data");
        return Decompress(Convert.FromBase64String(data));
    }

    /// <summary>Unpadded base64url.</summary>
    public static string CompressToBase64Url(byte[] data) => U.Base64UrlEncode(Compress(data));

    public static byte[] DecompressFromBase64Url(string data, int maxBytes = int.MaxValue) =>
        Decompress(U.Base64UrlDecode(data), maxBytes);

    private static uint Crc32(ReadOnlySpan<byte> data)
    {
        var crc = uint.MaxValue;
        foreach (var b in data) crc = CrcTable[(byte)(crc ^ b)] ^ (crc >> 8);
        return ~crc;
    }
}
