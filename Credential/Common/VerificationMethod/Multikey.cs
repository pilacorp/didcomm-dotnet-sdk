using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;

namespace Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;

/// <summary>
/// W3C Multikey: 'z' + base58btc(multicodec prefix + key). P-256 and P-384 public keys and P-256 secret keys.
/// secp256k1 has no Multikey form here, as in Go.
/// </summary>
public static class Multikey
{
    public static readonly byte[] P256PubMulticodec = [0x80, 0x24];
    private static readonly byte[] P384PubMulticodec = [0x81, 0x24];
    private static readonly byte[] P256PrivMulticodec = [0x86, 0x26];

    public static VerificationMethodKeyKind KindFromMultibase(string multibase)
    {
        PublicKeyFromMultibase(multibase);
        return VerificationMethodKeyKind.P256;
    }

    /// <summary>A P-256 public Multikey; any other curve is refused.</summary>
    public static ECPublicKeyParameters PublicKeyFromMultibase(string multibase)
    {
        var raw = Util.Multibase.DecodeBase58Btc(multibase);
        return raw.AsSpan().StartsWith(P256PubMulticodec)
            ? EcPublicKeyFromMultikeyBytes(raw)
            : throw new InvalidOperationException("multikey: not a p256-pub multikey");
    }

    /// <summary>A public Multikey, curve (P-256 or P-384) taken from its prefix.</summary>
    public static ECPublicKeyParameters EcPublicKeyFromMultibase(string multibase)
    {
        byte[] raw;
        try
        {
            raw = Util.Multibase.DecodeBase58Btc(multibase);
        }
        catch (ArgumentException e)
        {
            throw new InvalidOperationException($"multikey: {e.Message}", e);
        }
        return EcPublicKeyFromMultikeyBytes(raw);
    }

    public static ECPublicKeyParameters EcPublicKeyFromMultikeyBytes(byte[] raw)
    {
        var crv = raw.AsSpan().StartsWith(P256PubMulticodec) ? "P-256"
            : raw.AsSpan().StartsWith(P384PubMulticodec) ? "P-384"
            : throw new InvalidOperationException(
                $"multikey: unsupported multicodec prefix 0x{Convert.ToHexString(raw.AsSpan(0, Math.Min(raw.Length, 2)))}");
        var domain = VerificationMethodMaterial.Domain(crv);
        var compressed = raw[2..];
        if (compressed.Length != 1 + (domain.Curve.FieldSize + 7) / 8 || compressed[0] is not (2 or 3))
        {
            throw new InvalidOperationException($"multikey: invalid {crv} compressed point");
        }
        try
        {
            return new ECPublicKeyParameters("EC", domain.Curve.DecodePoint(compressed), domain);
        }
        catch (Exception e) when (e is ArgumentException or ArithmeticException)
        {
            throw new InvalidOperationException($"multikey: invalid {crv} compressed point", e);
        }
    }

    /// <summary>Multicodec prefix + compressed point of a P-256 or P-384 key.</summary>
    public static byte[] PubToMultikeyBytes(ECPublicKeyParameters publicKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        var prefix = IsCurve(publicKey, "P-256") ? P256PubMulticodec
            : IsCurve(publicKey, "P-384") ? P384PubMulticodec
            : throw new InvalidOperationException("multikey: unsupported curve");
        return [.. prefix, .. publicKey.Q.GetEncoded(true)];
    }

    public static string Encode(ECPublicKeyParameters publicKey) =>
        Util.Multibase.EncodeBase58Btc(PubToMultikeyBytes(publicKey));

    public static string EncodeP256(ECPublicKeyParameters publicKey) => Encode(publicKey);

    /// <summary>A P-256 secret Multikey ("z42t...").</summary>
    public static ECPrivateKeyParameters DecodeP256PrivateMultibase(string multibase)
    {
        var raw = Util.Multibase.DecodeBase58Btc(multibase);
        if (!raw.AsSpan().StartsWith(P256PrivMulticodec))
        {
            throw new InvalidOperationException("multikey: not a p256-priv multikey");
        }
        var domain = VerificationMethodMaterial.Domain("P-256");
        var d = new BigInteger(1, raw, 2, raw.Length - 2);
        if (raw.Length != 34 || d.SignValue == 0 || d.CompareTo(domain.N) >= 0)
        {
            throw new InvalidOperationException("multikey: invalid p256 secret key (want a 32-byte scalar)");
        }
        return new ECPrivateKeyParameters("EC", d, domain);
    }

    internal static bool IsCurve(ECPublicKeyParameters publicKey, string crv)
    {
        var domain = VerificationMethodMaterial.Domain(crv);
        return publicKey.Parameters.N.Equals(domain.N);
    }
}
