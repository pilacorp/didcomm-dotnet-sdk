using System.Security.Cryptography;
using System.Text;
using Newtonsoft.Json;

namespace Pila.CredentialSdk.DidComm;

public class JWE
{
    [JsonProperty("protected")]
    public string Protected { get; set; } = string.Empty;

    [JsonProperty("iv")]
    public string IV { get; set; } = string.Empty;

    [JsonProperty("ciphertext")]
    public string Ciphertext { get; set; } = string.Empty;

    [JsonProperty("tag")]
    public string Tag { get; set; } = string.Empty;
}

public static class Decryptor
{
    private const int TagSize = 16;

    public static string DecryptJwe(string jweStr, byte[] sharedKey)
    {
        var jwe = JsonConvert.DeserializeObject<JWE>(jweStr)
            ?? throw new ArgumentException("Invalid JWE format");

        var iv = Base64UrlDecode(jwe.IV);
        // Go opens ciphertext‖tag, so any split of the sealed bytes between the two fields decrypts.
        var sealedBytes = Base64UrlDecode(jwe.Ciphertext).Concat(Base64UrlDecode(jwe.Tag)).ToArray();
        if (sealedBytes.Length < TagSize) throw new CryptographicException("decryption failed: message too short");

        using var gcm = new AesGcm(sharedKey, TagSize);
        var ciphertext = sealedBytes.AsSpan(0, sealedBytes.Length - TagSize);
        var plaintext = new byte[ciphertext.Length];
        gcm.Decrypt(iv, ciphertext, sealedBytes.AsSpan(sealedBytes.Length - TagSize), plaintext);
        return Encoding.UTF8.GetString(plaintext);
    }

    private static byte[] Base64UrlDecode(string input)
    {
        var base64 = input.Replace('-', '+').Replace('_', '/');
        switch (base64.Length % 4)
        {
            case 2: base64 += "=="; break;
            case 3: base64 += "="; break;
        }
        return Convert.FromBase64String(base64);
    }
}
