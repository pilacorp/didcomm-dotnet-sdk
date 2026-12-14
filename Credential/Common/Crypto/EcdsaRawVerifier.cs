using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Crypto;

/// <summary>
/// Verifies raw ECDSA (r||s) over a pre-hashed digest (P-256 or secp256k1).
/// </summary>
public static class EcdsaRawVerifier
{
    public static bool Verify(ECPublicKeyParameters publicKey, byte[] digest32, byte[] signature)
    {
        // Go crypto.VerifyECDSA (ecdsa-sd-2023.go): a 65-byte go-ethereum R||S||V signature
        // (secp256k1 issuer base signature, a non-standard ecdsa-sd extension) drops its
        // trailing recovery byte before verifying. P-256 issuers and ephemeral keys are 64.
        if (signature.Length == 65)
        {
            signature = signature[..64];
        }
        // Go's ecdsa.Verify takes a digest of any length (its leftmost 32 bytes count). An empty one is refused: Go
        // panics on it for secp256k1.
        if (digest32.Length == 0 || signature.Length != 64)
        {
            return false;
        }

        var r = new BigInteger(1, signature, 0, 32);
        var s = new BigInteger(1, signature, 32, 32);
        var signer = new ECDsaSigner();
        signer.Init(false, publicKey);
        return signer.VerifySignature(digest32, r, s);
    }

    /// <summary>Go crypto.VerifyP256: exactly 64 bytes. The curve is the key's.</summary>
    public static bool VerifyP256(ECPublicKeyParameters publicKey, byte[] digest32, byte[] signature) =>
        signature.Length == 64 && Verify(publicKey, digest32, signature);

    /// <summary>
    /// Go crypto.ECDSAVerifySignature: a hex signature of 64 or 65 bytes (v: 0, 1, 27 or 28) over a ready digest,
    /// on the key's curve. Bad hex, length or recovery byte throws; a mismatch is false.
    /// </summary>
    public static bool VerifyHex(ECPublicKeyParameters publicKey, string signatureHex, byte[] digest)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        var signature = Convert.FromHexString(signatureHex);
        if (signature.Length is not (64 or 65))
        {
            throw new InvalidOperationException($"invalid signature length: got {signature.Length}, want 64 or 65 bytes");
        }
        // Go #236: v must be a real recovery id, or one signature has 252 more spellings.
        if (signature.Length == 65 && signature[64] is not (0 or 1 or 27 or 28))
        {
            throw new InvalidOperationException(
                $"invalid signature recovery byte: got {signature[64]}, want 0, 1, 27 or 28");
        }
        var verifier = new ECDsaSigner();
        verifier.Init(false, publicKey);
        return verifier.VerifySignature(digest, new BigInteger(1, signature, 0, 32), new BigInteger(1, signature, 32, 32));
    }

    public static ECPublicKeyParameters PublicKeyFromHex(string publicKeyHex, string curveName)
    {
        var pubBytes = Convert.FromHexString(
            Pila.CredentialSdk.DidComm.Credential.Common.Util.Util.RemoveHexPrefix(publicKeyHex));
        var curve = SecNamedCurves.GetByName(curveName);
        var domain = new ECDomainParameters(curve.Curve, curve.G, curve.N, curve.H);
        if (pubBytes.Length == 33)
        {
            pubBytes = curve.Curve.DecodePoint(pubBytes).GetEncoded(false);
        }
        var point = curve.Curve.DecodePoint(pubBytes);
        return new ECPublicKeyParameters("EC", point, domain);
    }
}
