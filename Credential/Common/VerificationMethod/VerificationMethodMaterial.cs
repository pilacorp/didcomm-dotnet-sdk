using System.Security.Cryptography;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto.Parameters;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;

namespace Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;

/// <summary>
/// Public keys from verification method material (Go verification-method/key_material.go). Every failure is an
/// <see cref="InvalidOperationException"/>.
/// </summary>
public static class VerificationMethodMaterial
{
    /// <summary>The EC key from publicKeyHex (secp256k1), else the JWK, else the Multikey.</summary>
    public static ECPublicKeyParameters EcPublicKeyFromEntry(VerificationMethodEntry vm)
    {
        if (vm == null) throw new InvalidOperationException("verification method is nil");
        if (!string.IsNullOrEmpty(vm.PublicKeyHex)) return Secp256k1PublicKeyFromHex(vm.PublicKeyHex);
        if (vm.PublicKeyJwk != null) return EcPublicKeyFromJwk(vm.PublicKeyJwk);
        if (!string.IsNullOrEmpty(vm.PublicKeyMultibase)) return Multikey.EcPublicKeyFromMultibase(vm.PublicKeyMultibase);
        throw new InvalidOperationException($"verification method '{vm.Id}' has no public key material");
    }

    /// <summary>
    /// The key a caller will use once it has decided, from <see cref="VerificationMethodKeyKindExtensions.FromEntry"/>,
    /// what the method holds. The kind prefers the JWK and the key prefers publicKeyHex, so a method carrying both
    /// could name one curve and sign with another; refuse that.
    /// </summary>
    public static ECPublicKeyParameters EcPublicKeyForKind(VerificationMethodEntry vm, VerificationMethodKeyKind kind)
    {
        var key = EcPublicKeyFromEntry(vm);
        var crv = kind switch
        {
            VerificationMethodKeyKind.P256 => "P-256",
            VerificationMethodKeyKind.Secp256k1 => "secp256k1",
            _ => throw new InvalidOperationException($"verification method '{vm.Id}' holds no EC key of kind {kind}")
        };
        if (!Multikey.IsCurve(key, crv))
        {
            throw new InvalidOperationException(
                $"verification method '{vm.Id}' declares a {crv} key but its key material is on another curve");
        }
        return key;
    }

    /// <summary>Compressed or uncompressed secp256k1 point in hex, "0x" optional.</summary>
    public static ECPublicKeyParameters Secp256k1PublicKeyFromHex(string publicKeyHex)
    {
        var bytes = Decode(() => Convert.FromHexString(U.RemoveHexPrefix(publicKeyHex)), "secp256k1 public key hex");
        if (!(bytes.Length == 33 && bytes[0] is 2 or 3 || bytes.Length == 65 && bytes[0] == 4))
        {
            throw new InvalidOperationException(
                $"secp256k1 public key: want 33 compressed or 65 uncompressed bytes, got {bytes.Length}");
        }
        var domain = Domain("secp256k1");
        var point = Decode(() => domain.Curve.DecodePoint(bytes), "secp256k1 public key");
        return new ECPublicKeyParameters("EC", point, domain);
    }

    /// <summary>An EC JWK on secp256k1, P-256 or P-384. Short coordinates are padded; off-curve points refused.</summary>
    public static ECPublicKeyParameters EcPublicKeyFromJwk(Jwk jwk)
    {
        if (jwk == null) throw new InvalidOperationException("jwk is nil");
        if (jwk.Kty != "EC") throw new InvalidOperationException($"unsupported key type: {jwk.Kty}");
        if (jwk.Crv is not ("secp256k1" or "P-256" or "P-384"))
        {
            throw new InvalidOperationException($"unsupported curve: {jwk.Crv} (want secp256k1, P-256 or P-384)");
        }
        return EcPublicKey(jwk.Crv,
            Decode(() => JsonMap.JwsDetached.DecodeSegment(jwk.X ?? ""), "X coordinate"),
            Decode(() => JsonMap.JwsDetached.DecodeSegment(jwk.Y ?? ""), "Y coordinate"));
    }

    /// <summary>As <see cref="EcPublicKeyFromJwk"/>, P-256 only.</summary>
    public static ECPublicKeyParameters P256PublicKeyFromJwk(Jwk jwk) =>
        jwk?.Crv == "P-256"
            ? EcPublicKeyFromJwk(jwk)
            : throw new InvalidOperationException($"unsupported curve: {jwk?.Crv} (want P-256)");

    /// <summary>The RSA key of a kty=RSA JWK. The caller disposes it.</summary>
    public static RSA RsaPublicKeyFromJwk(Jwk jwk)
    {
        if (jwk == null) throw new InvalidOperationException("jwk is nil");
        if (jwk.Kty != "RSA") throw new InvalidOperationException($"unsupported key type: {jwk.Kty}");
        if (string.IsNullOrEmpty(jwk.N) || string.IsNullOrEmpty(jwk.E))
        {
            throw new InvalidOperationException("RSA jwk missing n or e");
        }
        var parameters = new RSAParameters
        {
            Modulus = Decode(() => JsonMap.JwsDetached.DecodeSegment(jwk.N), "n"),
            Exponent = Decode(() => JsonMap.JwsDetached.DecodeSegment(jwk.E), "e")
        };
        return Decode(() => RSA.Create(parameters), "RSA public key");
    }

    internal static ECPublicKeyParameters EcPublicKey(string crv, byte[] x, byte[] y)
    {
        var domain = Domain(crv);
        var size = (domain.Curve.FieldSize + 7) / 8;
        if (x.Length > size || y.Length > size)
        {
            throw new InvalidOperationException(
                $"jwk {crv}: coordinates must be at most {size} bytes, got x={x.Length} y={y.Length}");
        }
        // ValidatePoint refuses an off-curve point; CreatePoint does not.
        var point = Decode(() => domain.Curve.ValidatePoint(new BigInteger(1, x), new BigInteger(1, y)), $"jwk {crv} point");
        return new ECPublicKeyParameters("EC", point, domain);
    }

    /// <summary>Domain parameters for a JOSE curve name (secp256k1, P-256, P-384).</summary>
    internal static ECDomainParameters Domain(string crv)
    {
        var curve = SecNamedCurves.GetByName(crv switch { "P-256" => "secp256r1", "P-384" => "secp384r1", _ => crv });
        return new ECDomainParameters(curve.Curve, curve.G, curve.N, curve.H);
    }

    private static T Decode<T>(Func<T> decode, string what)
    {
        try
        {
            return decode();
        }
        catch (Exception e) when (e is FormatException or ArgumentException or ArithmeticException or CryptographicException)
        {
            throw new InvalidOperationException($"invalid {what}: {e.Message}", e);
        }
    }
}
