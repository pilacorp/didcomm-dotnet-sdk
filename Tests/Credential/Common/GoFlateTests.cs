using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Compression;
using Pila.CredentialSdk.DidComm.Credential.DigitalCredential;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common;

/// <summary>
/// Compressed bytes against Go 1.26 compress/flate, gzip and zlib (go-flate-cases.json, made by govec-rv-ecdsa/flate: the
/// same generators run on both sides, the file holds the first 8 bytes of the SHA-256 of Go's output) and the gzip reader's
/// decisions against Go's gzip.Reader.
/// </summary>
public class GoFlateTests
{
    private sealed class Rng(ulong seed)
    {
        private ulong _x = seed * 0x9E3779B97F4A7C15 | 1;

        public ulong Next()
        {
            _x ^= _x << 13;
            _x ^= _x >> 7;
            _x ^= _x << 17;
            return _x;
        }
    }

    private static readonly string[] Words =
        "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi omicron pi rho sigma tau upsilon phi chi psi omega credential issuer subject status list revocation bitstring proof verification method did example"
            .Split(' ');

    private static byte[] Gen(string kind, int n, ulong seed)
    {
        var r = new Rng(seed);
        var output = new List<byte>(n + 64);
        switch (kind)
        {
            case "zeros":
                return new byte[n];
            case "random":
                while (output.Count < n) output.Add((byte)(r.Next() >> 32));
                break;
            case "text":
                string[] seps = [" ", " ", " ", "\n", ", ", ". "];
                while (output.Count < n)
                {
                    output.AddRange(Encoding.ASCII.GetBytes(Words[r.Next() % (ulong)Words.Length]));
                    output.AddRange(Encoding.ASCII.GetBytes(seps[r.Next() % (ulong)seps.Length]));
                }
                break;
            case "bits":
                while (output.Count < n) output.Add(r.Next() % 64 == 0 ? (byte)(1 << (int)(r.Next() % 8)) : (byte)0);
                break;
            case "abc":
                var period = (int)(seed % 7) + 1;
                for (var i = 0; output.Count < n; i++) output.Add((byte)('a' + i % period));
                break;
            case "json":
                for (var i = 0; output.Count < n; i++)
                {
                    var name = r.Next() % 1000;
                    output.AddRange(Encoding.ASCII.GetBytes($"{{\"id\":{i},\"name\":\"user{name}\",\"v\":{i * 3}.5}},"));
                }
                break;
            case "mixed":
                var q = n / 4;
                output.AddRange(Gen("text", q, seed));
                output.AddRange(Gen("random", q, seed));
                output.AddRange(Gen("zeros", q, seed));
                output.AddRange(Gen("text", n - 3 * q, seed + 1));
                break;
        }
        return output.Take(n).ToArray();
    }

    private static string Hash(byte[] b) => Convert.ToHexString(SHA256.HashData(b))[..16].ToLowerInvariant();

    [Fact]
    public void Compression_IsByteForByteGo()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Credential/Common/Proofs/go-flate-cases.json");
        var cases = JsonDocument.Parse(File.ReadAllText(path)).RootElement;
        var diffs = new List<string>();
        foreach (var c in cases.EnumerateArray())
        {
            var (kind, n, seed) = (c.GetProperty("k").GetString()!, c.GetProperty("n").GetInt32(), c.GetProperty("s").GetUInt64());
            var data = Gen(kind, n, seed);
            foreach (var level in c.GetProperty("flate").EnumerateObject())
            {
                var got = GoFlate.Deflate(data, int.Parse(level.Name, CultureInfo.InvariantCulture));
                if (Hash(got) != level.Value.GetString()) diffs.Add($"{kind} n={n} seed={seed} flate level {level.Name}");
            }
            if (n >= 1_000_000 && n != 1_200_000) continue; // the 17 MB cases: the two levels above are the point
            var gzip = Gzip.Compress(data);
            if (Hash(gzip) != c.GetProperty("gzip").GetString() || gzip.Length != c.GetProperty("gzipLen").GetInt32())
                diffs.Add($"{kind} n={n} seed={seed} gzip");
            if (Hash(Gzip.ZlibBestCompression(data)) != c.GetProperty("zlib").GetString()) diffs.Add($"{kind} n={n} seed={seed} zlib");
            if (n <= 300000) Assert.Equal(data, Gzip.Decompress(gzip));
        }
        Assert.Empty(diffs);
    }

    // The reviewer's probe, from Go's zlib.NewWriterLevel(BestCompression): the status list lst.
    [Theory]
    [InlineData("", "eNoBAAD__wAAAAE")]
    [InlineData("00", "eNpiAAQAAP__AAEAAQ")]
    public void StatusList_Lst_IsGoBytes(string hex, string lst)
    {
        var bytes = Convert.FromHexString(hex);
        Assert.Equal(lst, StatusList.FromBytes(bytes, 1).Encode());
        Assert.Equal(bytes, StatusList.Decode(lst, 1).Bytes());
    }

    [Fact]
    public void StatusList_ThousandZeroBytes_IsGoBytes()
    {
        Assert.Equal("eNpiGAWjYBQMewAIAAD__wPoAAE", StatusList.FromBytes(new byte[1000], 1).Encode());
    }

    private static string Decide(byte[] input)
    {
        try
        {
            return Hash(Gzip.Decompress(input))[..12];
        }
        catch (InvalidDataException)
        {
            return "E";
        }
    }

    // Go's readHeader ignores the reserved FLG bits 5-7 and FTEXT (bit 0); Go main printed 01 02 03 for each of these
    // headers, over a member that holds {1,2,3}. A set FEXTRA/FNAME/FCOMMENT/FHCRC bit with no field behind it fails.
    [Theory]
    [InlineData(0x01)]
    [InlineData(0x20)]
    [InlineData(0x40)]
    [InlineData(0x80)]
    [InlineData(0xe1)]
    public void GzipReader_IgnoresReservedFlagBits(int flags)
    {
        var member = Gzip.Compress([1, 2, 3]);
        member[3] = (byte)flags;
        Assert.Equal(new byte[] { 1, 2, 3 }, Gzip.Decompress(member));
        foreach (var field in new[] { 0x02, 0x04, 0x08, 0x10 })
        {
            member[3] = (byte)(flags | field);
            Assert.Throws<InvalidDataException>(() => Gzip.Decompress(member));
        }
    }

    // Go gzip.NewReader + io.ReadAll on every single-bit flip, every truncation and a set of suffixes of seven valid
    // inputs (govec-rv-ecdsa/gzr): same accept or reject, same bytes. Trailing bytes that are not a whole member fail.
    [Fact]
    public void GzipReader_DecidesAsGo()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Credential/Common/Proofs/go-gzip-cases.json");
        var doc = JsonDocument.Parse(File.ReadAllText(path)).RootElement;
        var bases = doc.GetProperty("bases").EnumerateArray().Select(e => Convert.FromHexString(e.GetString()!)).ToList();
        var expected = doc.GetProperty("results").EnumerateArray().Select(e => e.GetString()!).ToList();

        var suffixes = new List<byte[]>();
        for (var k = 1; k <= 12; k++) suffixes.Add(new byte[k]);
        suffixes.AddRange(
        [
            [0x1f], [0x1f, 0x8b], [0x1f, 0x8b, 8], Gzip.Compress("x"u8.ToArray()),
            [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff], [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff, 3, 0], [0, 0, 0, 0],
        ]);

        var at = 0;
        var diffs = new List<string>();
        void Check(string what, byte[] input)
        {
            var got = Decide(input);
            if (got != expected[at]) diffs.Add($"#{at} {what}: Go {expected[at]}, .NET {got}");
            at++;
        }
        for (var bi = 0; bi < bases.Count; bi++)
        {
            var b = bases[bi];
            for (var i = 0; i < b.Length; i++)
            {
                for (var j = 0; j < 8; j++)
                {
                    var c = (byte[])b.Clone();
                    c[i] ^= (byte)(1 << j);
                    Check($"base {bi} flip {i}.{j}", c);
                }
            }
            for (var n = 0; n < b.Length; n++) Check($"base {bi} cut at {n}", b[..n]);
            foreach (var s in suffixes) Check($"base {bi} + {Convert.ToHexString(s)}", [.. b, .. s]);
        }
        Assert.Equal(expected.Count, at);
        Assert.Empty(diffs);
    }

    // The reviewer's probe: a valid member followed by 8 zero bytes ("unexpected EOF" in Go) or 10 ("invalid header").
    [Theory]
    [InlineData(8)]
    [InlineData(10)]
    public void TrailingZeroBytesAfterTheLastMember_AreRefused(int zeros)
    {
        var member = Convert.FromBase64String("H4sIAAAAAAACE2MEABvfBaUBAAAA");
        Assert.Equal([1], Gzip.Decompress(member));
        Assert.Throws<InvalidDataException>(() => Gzip.Decompress([.. member, .. new byte[zeros]]));
    }
}
