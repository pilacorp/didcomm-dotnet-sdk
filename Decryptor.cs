using System.Security.Cryptography;
using System.Text;
using Newtonsoft.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;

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

    private static readonly System.Text.Json.JsonSerializerOptions Options = new() { PropertyNameCaseInsensitive = true };

    /// <summary>
    /// Opens a JWE made by <see cref="Encryptor.Encrypt"/> (or Go). The protected header is not
    /// authenticated and is ignored. Malformed input throws <see cref="ArgumentException"/>,
    /// <see cref="FormatException"/> or <see cref="CryptographicException"/>.
    /// </summary>
    public static string DecryptJwe(string jweStr, byte[] sharedKey)
    {
        JWE? jwe;
        // System.Text.Json, as encoding/json: strict syntax and no number-to-string conversion.
        try { jwe = System.Text.Json.JsonSerializer.Deserialize<JWE>(jweStr, Options); }
        catch (System.Text.Json.JsonException e) { throw new ArgumentException($"unmarshal error: {e.Message}", e); }
        if (jwe == null) throw new ArgumentException("unmarshal error: not a JSON object");

        // Go decodes JWE parts with base64.RawURLEncoding (strict: no '=', '+' or '/').
        var iv = Util.Base64UrlDecode(jwe.IV ?? "");
        var ciphertext = Util.Base64UrlDecode(jwe.Ciphertext ?? "");
        var tag = Util.Base64UrlDecode(jwe.Tag ?? "");

        AesGcm gcm;
        try { gcm = new AesGcm(sharedKey, TagSize); }
        catch (ArgumentException e) { throw new CryptographicException($"aes new cipher error: {e.Message}", e); }
        using (gcm)
        {
            if (iv.Length != 12) throw new CryptographicException("decryption failed: iv must be 12 bytes");
            try
            {
                // Go opens ciphertext‖tag, so any split of the sealed bytes between the two fields decrypts.
                return Open(gcm, iv, ciphertext.Concat(tag).ToArray());
            }
            catch (AuthenticationTagMismatchException) when (CryptographicOperations.FixedTimeEquals(tag, sharedKey.AsSpan(0, TagSize)))
            {
                // Legacy messages carry key[:16] as "tag" and the real tag at the end of "ciphertext". Go means
                // to read them but retries the identical bytes; GCM still authenticates the message here.
                return Open(gcm, iv, ciphertext);
            }
        }
    }

    private static string Open(AesGcm gcm, byte[] iv, byte[] sealedBytes)
    {
        if (sealedBytes.Length < TagSize) throw new CryptographicException("decryption failed: message too short");
        var body = sealedBytes.AsSpan(0, sealedBytes.Length - TagSize);
        var plaintext = new byte[body.Length];
        gcm.Decrypt(iv, body, sealedBytes.AsSpan(body.Length), plaintext);
        return Encoding.UTF8.GetString(plaintext);
    }
}
