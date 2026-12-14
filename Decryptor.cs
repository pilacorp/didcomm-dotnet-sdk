using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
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

    // Go's JWE: names match in any case, a repeated member takes the last string, null keeps the earlier one.
    private static readonly GoShape Shape = GoShape.Struct(
        ("protected", GoShape.String), ("iv", GoShape.String), ("ciphertext", GoShape.String), ("tag", GoShape.String));

    /// <summary>
    /// Opens a JWE made by <see cref="Encryptor.Encrypt(byte[], string)"/> (or Go) and reads the plaintext as UTF-8.
    /// Go returns the plaintext bytes as they are; bytes that are not UTF-8 come back here as U+FFFD, so read a payload
    /// that may be binary with <see cref="DecryptJweBytes"/>. The protected header is not authenticated and is ignored.
    /// Malformed input throws <see cref="ArgumentException"/>, <see cref="FormatException"/> or
    /// <see cref="CryptographicException"/>.
    /// </summary>
    public static string DecryptJwe(string jweStr, byte[] sharedKey) =>
        Encoding.UTF8.GetString(DecryptJweBytes(jweStr, sharedKey));

    /// <summary>The plaintext bytes exactly, as <see cref="DecryptJwe"/> but without reading them as text.</summary>
    public static byte[] DecryptJweBytes(string jweStr, byte[] sharedKey)
    {
        JsonNode? parsed;
        // System.Text.Json, as encoding/json: strict syntax and no number-to-string conversion.
        try { parsed = Shape.Decode(jweStr); }
        catch (System.Text.Json.JsonException e) { throw new ArgumentException($"unmarshal error: {e.Message}", e); }
        if (parsed == null) throw new ArgumentException("unmarshal error: not a JSON object");
        string Part(string name) => parsed[name]?.GetValue<string>() ?? "";

        // As Go (RawURLEncoding): no '=', '+' or '/'; line breaks and unused trailing bits pass. Go exits on bad input.
        var iv = Util.RawUrlDecode(Part("iv"));
        var ciphertext = Util.RawUrlDecode(Part("ciphertext"));
        var tag = Util.RawUrlDecode(Part("tag"));

        AesGcm gcm;
        try { gcm = new AesGcm(sharedKey, TagSize); }
        catch (ArgumentException e) { throw new CryptographicException($"aes new cipher error: {e.Message}", e); }
        using (gcm)
        {
            if (iv.Length != 12) throw new CryptographicException("decryption failed: iv must be 12 bytes");
            // Go opens ciphertext‖tag, so any split of the sealed bytes between the two fields decrypts. Its retry
            // for old messages (tag = key[:16]) repeats these bytes and fails, so there is none here.
            return Open(gcm, iv, ciphertext.Concat(tag).ToArray());
        }
    }

    private static byte[] Open(AesGcm gcm, byte[] iv, byte[] sealedBytes)
    {
        if (sealedBytes.Length < TagSize) throw new CryptographicException("decryption failed: message too short");
        var body = sealedBytes.AsSpan(0, sealedBytes.Length - TagSize);
        var plaintext = new byte[body.Length];
        gcm.Decrypt(iv, body, sealedBytes.AsSpan(body.Length), plaintext);
        return plaintext;
    }
}
