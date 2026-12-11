using System.Buffers.Binary;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Compression;

/// <summary>
/// GZIP plus base64, Go credential/common/util/compress.go: compress/gzip at the default level, bytes as Go writes
/// them (<see cref="GoFlate"/>), and a reader that accepts and refuses what Go's does.
/// </summary>
public static class Gzip
{
    private static readonly uint[] CrcTable = Enumerable.Range(0, 256).Select(n =>
    {
        var c = (uint)n;
        for (var k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xedb88320 ^ (c >> 1) : c >> 1;
        return c;
    }).ToArray();

    /// <summary>gzip.NewWriter(w): no name, time or comment, OS 255, default level.</summary>
    public static byte[] Compress(byte[] data)
    {
        var deflated = GoFlate.Deflate(data, -1);
        var result = new byte[10 + deflated.Length + 8];
        result[0] = 0x1f;
        result[1] = 0x8b;
        result[2] = 8;
        result[9] = 0xff;
        deflated.CopyTo(result, 10);
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(10 + deflated.Length), Crc32(0, data));
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(14 + deflated.Length), (uint)data.Length);
        return result;
    }

    /// <summary>
    /// Inflates every member in turn and nothing else, as Go's gzip.Reader and io.ReadAll: empty input, a truncated
    /// member, a bad header, CRC-32 or length, and any bytes after the last member that are not a whole member, are
    /// refused (<see cref="InvalidDataException"/>), as is output past <paramref name="maxBytes"/>.
    /// </summary>
    public static byte[] Decompress(byte[] data, int maxBytes = int.MaxValue)
    {
        using var output = new MemoryStream();
        var pos = 0;
        for (var first = true; ; first = false)
        {
            if (pos == data.Length)
            {
                if (first) throw new InvalidDataException("gzip: EOF");
                return output.ToArray();
            }
            pos = ReadHeader(data, pos);
            var memberStart = output.Length;
            pos = GoFlate.Inflate(data, pos, output, maxBytes);
            if (data.Length - pos < 8) throw new InvalidDataException("unexpected EOF");
            var body = output.GetBuffer().AsSpan((int)memberStart, (int)(output.Length - memberStart));
            if (BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(pos)) != Crc32(0, body)
                || BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(pos + 4)) != (uint)body.Length)
            {
                throw new InvalidDataException("gzip: invalid checksum");
            }
            pos += 8;
        }
    }

    // Go readHeader (RFC 1952 §2.3.1): returns the index of the first byte after the header.
    private static int ReadHeader(byte[] data, int pos)
    {
        var start = pos;
        if (data.Length - pos < 10) throw new InvalidDataException("unexpected EOF");
        if (data[pos] != 0x1f || data[pos + 1] != 0x8b || data[pos + 2] != 8) throw new InvalidDataException("gzip: invalid header");
        var flags = data[pos + 3];
        pos += 10;
        if ((flags & 0x04) != 0)
        {
            if (data.Length - pos < 2) throw new InvalidDataException("unexpected EOF");
            var extra = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(pos));
            if (data.Length - pos - 2 < extra) throw new InvalidDataException("unexpected EOF");
            pos += 2 + extra;
        }
        foreach (var flag in new byte[] { 0x08, 0x10 })
        {
            if ((flags & flag) == 0) continue;
            // A NUL-terminated string of at most 511 bytes.
            var end = pos;
            while (true)
            {
                if (end - pos >= 512) throw new InvalidDataException("gzip: invalid header");
                if (end >= data.Length) throw new InvalidDataException("unexpected EOF");
                if (data[end++] == 0) break;
            }
            pos = end;
        }
        if ((flags & 0x02) != 0)
        {
            if (data.Length - pos < 2) throw new InvalidDataException("unexpected EOF");
            if (BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(pos)) != (ushort)Crc32(0, data.AsSpan(start, pos - start)))
                throw new InvalidDataException("gzip: invalid header");
            pos += 2;
        }
        return pos;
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
        Decompress(U.RawUrlDecode(data), maxBytes);

    /// <summary>zlib.NewWriterLevel(w, BestCompression) as one Write: header 78 da, deflate, big-endian Adler-32.</summary>
    internal static byte[] ZlibBestCompression(byte[] data)
    {
        var deflated = GoFlate.Deflate(data, 9);
        var result = new byte[2 + deflated.Length + 4];
        result[0] = 0x78;
        result[1] = 0xda;
        deflated.CopyTo(result, 2);
        uint a = 1, b = 0;
        foreach (var x in data)
        {
            a = (a + x) % 65521;
            b = (b + a) % 65521;
        }
        BinaryPrimitives.WriteUInt32BigEndian(result.AsSpan(2 + deflated.Length), b << 16 | a);
        return result;
    }

    private static uint Crc32(uint crc, ReadOnlySpan<byte> data)
    {
        crc = ~crc;
        foreach (var b in data) crc = CrcTable[(byte)(crc ^ b)] ^ (crc >> 8);
        return ~crc;
    }
}
