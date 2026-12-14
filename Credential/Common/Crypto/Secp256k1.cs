using System.Security.Cryptography;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using Pila.CredentialSdk.DidComm.Credential.DidV2;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Crypto;

/// <summary>secp256k1 helpers with go-ethereum behaviour (Go credential/common/crypto/crypto.go).</summary>
public static class Secp256k1
{
    /// <summary>Decodes a "0x"-prefixed hex key; the prefix is required.</summary>
    public static byte[] KeyToBytes(string key) => key.StartsWith("0x", StringComparison.Ordinal)
        ? Convert.FromHexString(key[2..])
        : throw new ArgumentException("key is not in hex format");

    /// <summary>Exactly 32 bytes, in [1, n).</summary>
    public static ECPrivateKeyParameters ParsePrivateKey(byte[] privateKey)
    {
        if (privateKey.Length != 32)
        {
            throw new ArgumentException("private key must be 32 bytes");
        }
        var curve = SecNamedCurves.GetByName("secp256k1");
        var d = new BigInteger(1, privateKey);
        if (d.SignValue == 0 || d.CompareTo(curve.N) >= 0)
        {
            throw new ArgumentException("invalid private key");
        }
        return new ECPrivateKeyParameters(d, new ECDomainParameters(curve.Curve, curve.G, curve.N, curve.H));
    }

    /// <summary>Signs SHA-256(message): hex of r||s||v with v 0 or 1, low-S.</summary>
    public static string SignMessage(byte[] privateKey, byte[] message)
    {
        ParsePrivateKey(privateKey);
        var signature = EthCrypto.SignDigest(SHA256.HashData(message), privateKey);
        signature[64] -= 27;
        return Convert.ToHexString(signature).ToLowerInvariant();
    }

    /// <summary>
    /// Verifies a signature over SHA-256(message) with a 33-byte compressed key. 65 bytes: recover and compare.
    /// 64 bytes: plain verification, which refuses a high-S signature.
    /// </summary>
    public static bool VerifySignature(byte[] publicKey, byte[] message, byte[] signature)
    {
        if (publicKey.Length != 33 || publicKey[0] is not (2 or 3) || message.Length == 0 || signature.Length is not (64 or 65))
        {
            return false;
        }
        try
        {
            var curve = SecNamedCurves.GetByName("secp256k1");
            var point = curve.Curve.DecodePoint(publicKey);
            var digest = SHA256.HashData(message);
            var r = new BigInteger(1, signature, 0, 32);
            var s = new BigInteger(1, signature, 32, 32);
            if (r.SignValue == 0 || s.SignValue == 0 || r.CompareTo(curve.N) >= 0 || s.CompareTo(curve.N) >= 0)
            {
                return false;
            }
            if (signature.Length == 65)
            {
                // ponytail: recovery ids 2 and 3 (r + n < p, probability 2^-128) are refused.
                return signature[64] <= 1 && EthCrypto.RecoverAddress(digest, signature)
                    == EthCrypto.AddressFromPublicKeyHex(Convert.ToHexString(publicKey));
            }
            if (s.CompareTo(curve.N.ShiftRight(1)) > 0)
            {
                return false;
            }
            var verifier = new ECDsaSigner();
            verifier.Init(false, new ECPublicKeyParameters(point, new ECDomainParameters(curve.Curve, curve.G, curve.N, curve.H)));
            return verifier.VerifySignature(digest, r, s);
        }
        catch (Exception e) when (e is ArgumentException or ArithmeticException or InvalidOperationException)
        {
            return false;
        }
    }

    /// <summary>JCS-transforms the JSON, then <see cref="VerifySignature"/>; invalid JSON is false.</summary>
    public static bool VerifyJsonSignature(byte[] publicKey, byte[] json, byte[] signature)
    {
        byte[] canonical;
        try
        {
            canonical = Rfc8785.Transform(json);
        }
        catch (InvalidOperationException)
        {
            return false;
        }
        return VerifySignature(publicKey, canonical, signature);
    }
}
