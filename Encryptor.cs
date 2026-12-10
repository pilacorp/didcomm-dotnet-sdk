using System.Text;
using Pila.CredentialSdk.DidComm.Crypto;
using Pila.CredentialSdk.DidComm.Jwe;

namespace Pila.CredentialSdk.DidComm;

public static class Encryptor
{
    public static string Encrypt(byte[] key, string plaintext) => Encrypt(key, Encoding.UTF8.GetBytes(plaintext));

    /// <summary>As <see cref="Encrypt(byte[], string)"/> for a payload that is not text (Go's string carries any bytes).</summary>
    public static string Encrypt(byte[] key, byte[] plaintextBytes)
    {
        var (nonce, ciphertext, tag) = AesGcmHelper.EncryptAesGcm(key, plaintextBytes);

        return JweBuilder.BuildJwe(nonce, ciphertext, tag);
    }
}
