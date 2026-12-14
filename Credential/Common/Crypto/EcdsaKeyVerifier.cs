namespace Pila.CredentialSdk.DidComm.Credential.Common.Crypto;

/// <summary>
/// ECDSA key pair verification utilities.
/// </summary>
public static class EcdsaKeyVerifier
{
    /// <summary>
    /// Whether a secp256k1 private key (32 bytes of hex) and a public key (compressed or uncompressed hex) match.
    /// As in Go neither takes a "0x" prefix, and a key that does not parse is an error, not "false".
    /// </summary>
    public static bool VerifyKeyPairFromHex(string privateKeyHex, string publicKeyHex)
    {
        try
        {
            var privateKey = Secp256k1.ParsePrivateKey(Convert.FromHexString(privateKeyHex));
            var encoded = Convert.FromHexString(publicKeyHex);
            if (!(encoded.Length == 33 && encoded[0] is 2 or 3 || encoded.Length == 65 && encoded[0] == 4))
            {
                throw new ArgumentException("invalid public key");
            }
            var domain = privateKey.Parameters;
            return domain.Curve.DecodePoint(encoded).Equals(domain.G.Multiply(privateKey.D).Normalize());
        }
        catch (Exception e) when (e is ArgumentException or FormatException or ArithmeticException)
        {
            throw new InvalidOperationException($"Key pair verification failed: {e.Message}", e);
        }
    }
}
