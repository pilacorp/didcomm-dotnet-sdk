using System.Security.Cryptography;
using Newtonsoft.Json.Linq;
using Pila.CredentialSdk.DidComm.Tests.Credential.DidV2;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests;

public class DidCommTests
{
    private const string PubA = "034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";
    private const string PubB = "04466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f276728176c3c6431f8eeda4538dc37c865e2784f3a9e77d044f33e407797e1278a";
    private static readonly string PrivA = new('1', 64);
    private static readonly string PrivB = new('2', 64);
    private static readonly byte[] Shared = Convert.FromHexString(GoVectors.Shared);

    private static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

    [Fact]
    public void SharedSecretMatchesGo()
    {
        Assert.Equal(GoVectors.Shared, Hex(Ecdh.GetFromKeys(PubA, PrivB)));
        Assert.Equal(GoVectors.Shared2, Hex(Ecdh.GetFromKeys(PubB, PrivA)));
        // Compressed and hybrid forms of the same point.
        var compressed = (Convert.FromHexString(PubB[^2..])[0] % 2 == 0 ? "02" : "03") + PubB[2..66];
        var hybrid = (compressed.StartsWith("02") ? "06" : "07") + PubB[2..];
        Assert.Equal(GoVectors.Shared2, Hex(Ecdh.GetFromKeys(compressed, PrivA)));
        Assert.Equal(GoVectors.Shared2, Hex(Ecdh.GetFromKeys(hybrid, PrivA)));
    }

    // Go does not range-check the private key: short, long and >= n keys are all accepted.
    [Theory]
    [InlineData("05", GoVectors.Edge0)]
    [InlineData("22222222222222222222222222222222222222222222222222222222222222229999", GoVectors.Edge1)]
    [InlineData("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364142", GoVectors.Edge2)]
    [InlineData("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", GoVectors.Edge3)]
    public void UnusualPrivateKeys(string priv, string goSecret) => Assert.Equal(goSecret, Hex(Ecdh.GetFromKeys(PubA, priv)));

    // A scalar that reduces to zero gives Go's all-zero secret unless refused.
    [Theory]
    [InlineData("")]
    [InlineData("00")]
    [InlineData("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")]
    [InlineData("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd036414101")]
    [InlineData("000000000000000000000000000000000000000000000000000000000000000001")]
    public void ZeroScalar(string priv)
    {
        Assert.Equal(new byte[32], Ecdh.GetFromKeys(PubA, priv));
        Assert.Throws<InvalidOperationException>(() => Ecdh.GetFromKeys(PubA, priv, refuseZeroKey: true));
    }

    [Fact]
    public void BadKeysAreRefused()
    {
        foreach (var pub in new[] { "0x" + PubA, "zz", "00", "", "05" + PubA[2..], "04" + PubB[2..^2] + "00", PubA[..^2] })
        {
            Assert.Throws<InvalidOperationException>(() => Ecdh.GetFromKeys(pub, PrivA));
        }
        Assert.Throws<InvalidOperationException>(() => Ecdh.GetFromKeys(PubA, "0x" + PrivA));
    }

    [Fact]
    public void DecryptsGoMessages()
    {
        Assert.Equal("hello <didcomm> é", Decryptor.DecryptJwe(GoVectors.Enc, Shared));
        Assert.Equal("", Decryptor.DecryptJwe(GoVectors.EncEmpty, Shared));
        Assert.Equal("k16", Decryptor.DecryptJwe(GoVectors.Enc16, Shared[..16]));
    }

    [Fact]
    public void EnvelopeMatchesGoBytes()
    {
        var go = JObject.Parse(GoVectors.Enc);
        byte[] B64(string name) => Pila.CredentialSdk.DidComm.Credential.Common.Util.Util.Base64UrlDecode((string)go[name]!);
        Assert.Equal(GoVectors.Enc, Pila.CredentialSdk.DidComm.Jwe.JweBuilder.BuildJwe(B64("iv"), B64("ciphertext"), B64("tag")));
        var mine = JObject.Parse(Encryptor.Encrypt(Shared, "x"));
        Assert.Equal((string)go["protected"]!, (string)mine["protected"]!);
        Assert.NotEqual((string)mine["iv"]!, (string)JObject.Parse(Encryptor.Encrypt(Shared, "x"))["iv"]!);
    }

    [Fact]
    public void ProtectedHeaderIsNotRead()
    {
        var jwe = JObject.Parse(GoVectors.Enc);
        jwe["protected"] = "anything";
        Assert.Equal("hello <didcomm> é", Decryptor.DecryptJwe(jwe.ToString(), Shared));
        jwe.Remove("protected");
        Assert.Equal("hello <didcomm> é", Decryptor.DecryptJwe(jwe.ToString(), Shared));
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("{\"iv\":1}")]
    [InlineData("{'iv':''}")]
    [InlineData("{} x")]
    public void NotAJweIsRefused(string input) =>
        Assert.StartsWith("unmarshal error", Assert.Throws<ArgumentException>(() => Decryptor.DecryptJwe(input, Shared)).Message);

    [Fact]
    public void BadKeysAndIvAreErrors()
    {
        Assert.ThrowsAny<CryptographicException>(() => Decryptor.DecryptJwe(GoVectors.Enc, new byte[31]));
        Assert.ThrowsAny<CryptographicException>(() => Decryptor.DecryptJwe(GoVectors.Enc, new byte[32]));
        Assert.ThrowsAny<CryptographicException>(() => Encryptor.Encrypt(new byte[31], "x"));
        var jwe = JObject.Parse(GoVectors.Enc);
        jwe["iv"] = "AAAA";
        Assert.ThrowsAny<CryptographicException>(() => Decryptor.DecryptJwe(jwe.ToString(), Shared));
        Assert.ThrowsAny<CryptographicException>(() => Decryptor.DecryptJwe("{}", Shared));
    }

    // Old messages ("ciphertext" holds ciphertext‖tag, "tag" is key[:16]) fail, as in Go v1.14.1.
    [Fact]
    public void LegacyMessagesAreRefusedAsByGo()
    {
        // Go v1.14.1 DecryptJWE on these bytes with key 01..20: "decryption failed: cipher: message authentication failed".
        const string legacy = """{"iv":"AAAAAAAAAAAAAAAA","ciphertext":"qhy8eN4spi9iWpGrdd8JAuguf4rP0g","tag":"AQIDBAUGBwgJCgsMDQ4PEA"}""";
        var key = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
        Assert.ThrowsAny<CryptographicException>(() => Decryptor.DecryptJwe(legacy, key));
        // The bytes are a genuine message: read as ciphertext‖tag alone they open.
        var jwe = JObject.Parse(legacy);
        jwe["tag"] = "";
        Assert.Equal("legacy", Decryptor.DecryptJwe(jwe.ToString(), key));
    }
}
