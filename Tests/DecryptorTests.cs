using System.Security.Cryptography;
using Newtonsoft.Json.Linq;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests;

public class DecryptorTests
{
    private static readonly byte[] Key = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();

    [Fact]
    public void RoundTrip() =>
        Assert.Equal("hello didcomm", Decryptor.DecryptJwe(Encryptor.Encrypt(Key, "hello didcomm"), Key));

    // Go didcomm.Encrypt(key, "\xa1\x63abc\xff") with key 01..20 (govec-rv-ecdsa/dc): DecryptJWE returns those bytes.
    private const string GoBinaryJwe =
        "{\"protected\":\"eyJhbGciOiJFQ0RILUVTIiwiY3J2Ijoic2VjcDI1NmsxIiwiZW5jIjoiQTI1NkdDTSIsInR5cCI6ImFwcGxpY2F0aW9uL2RpZGNvbW0tZW5jcnlwdGVkK2pzb24ifQ\"," +
        "\"iv\":\"kZ0ETPftMMZ2b8dy\",\"ciphertext\":\"FutTg-T0\",\"tag\":\"C692J9JiONuI_3YYJYeMPw\"}";

    [Fact]
    public void DecryptJweBytes_ReturnsGoPlaintextExactly_AndTheStringApiReplacesBadBytes()
    {
        var plaintext = new byte[] { 0xa1, 0x63, 0x61, 0x62, 0x63, 0xff };
        Assert.Equal(plaintext, Decryptor.DecryptJweBytes(GoBinaryJwe, Key));
        Assert.Equal("\uFFFDcabc\uFFFD", Decryptor.DecryptJwe(GoBinaryJwe, Key));
        Assert.Equal(plaintext, Decryptor.DecryptJweBytes(Encryptor.Encrypt(Key, plaintext), Key));
    }

    // Go opens ciphertext‖tag, so moving tag bytes into the ciphertext field still decrypts.
    [Theory]
    [InlineData(0)]
    [InlineData(5)]
    [InlineData(16)]
    public void AnySplitOfCiphertextAndTag(int tagBytesKept)
    {
        var jwe = JObject.Parse(Encryptor.Encrypt(Key, "hello didcomm"));
        var sealedBytes = B64(jwe["ciphertext"]!).Concat(B64(jwe["tag"]!)).ToArray();
        var cut = sealedBytes.Length - tagBytesKept;
        jwe["ciphertext"] = B64(sealedBytes[..cut]);
        jwe["tag"] = B64(sealedBytes[cut..]);
        Assert.Equal("hello didcomm", Decryptor.DecryptJwe(jwe.ToString(), Key));
    }

    [Fact]
    public void TamperedTagIsRefused()
    {
        var jwe = JObject.Parse(Encryptor.Encrypt(Key, "hello didcomm"));
        var tag = B64(jwe["tag"]!);
        tag[0] ^= 1;
        jwe["tag"] = B64(tag);
        Assert.ThrowsAny<CryptographicException>(() => Decryptor.DecryptJwe(jwe.ToString(), Key));
    }

    [Fact]
    public void ShorterThanATagIsRefused()
    {
        var jwe = JObject.Parse(Encryptor.Encrypt(Key, "x"));
        jwe["ciphertext"] = "";
        jwe["tag"] = B64(new byte[15]);
        Assert.ThrowsAny<CryptographicException>(() => Decryptor.DecryptJwe(jwe.ToString(), Key));
    }

    // Go decodes with base64.RawURLEncoding: padding and the standard '+'/'/' alphabet are refused.
    [Theory]
    [InlineData("ciphertext")]
    [InlineData("tag")]
    [InlineData("iv")]
    public void NonCanonicalBase64UrlIsRefused(string field)
    {
        var jwe = JObject.Parse(Encryptor.Encrypt(Key, "hello didcomm"));
        jwe[field] = ((string)jwe[field]!) + "="; // padding is not allowed
        Assert.ThrowsAny<FormatException>(() => Decryptor.DecryptJwe(jwe.ToString(), Key));
    }

    private static byte[] B64(JToken t)
    {
        var s = ((string)t!).Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(s.PadRight(s.Length + (4 - s.Length % 4) % 4, '='));
    }

    private static string B64(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
