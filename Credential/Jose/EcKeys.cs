using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

namespace Pila.CredentialSdk.DidComm.Credential.Jose;

/// <summary>The two curves of the jose layer, P-256 (ES256) and secp256k1 (ES256K), on BouncyCastle keys.</summary>
public static class EcKeys
{
    public const string P256 = "P-256";
    public const string Secp256k1 = "secp256k1";

    private static readonly ECDomainParameters P256Domain = Domain("secp256r1");
    private static readonly ECDomainParameters Secp256k1Domain = Domain("secp256k1");

    private static ECDomainParameters Domain(string name)
    {
        var c = SecNamedCurves.GetByName(name);
        return new ECDomainParameters(c.Curve, c.G, c.N, c.H);
    }

    /// <summary>A private key from its scalar; d must be in [1, n-1], else BadKey.</summary>
    public static ECPrivateKeyParameters PrivateKey(string curve, byte[] d)
    {
        var domain = DomainOf(curve);
        var scalar = new BigInteger(1, d);
        if (scalar.SignValue <= 0 || scalar.CompareTo(domain.N) >= 0) throw new JoseException(JoseError.BadKey, "d outside [1, n-1]");
        return new ECPrivateKeyParameters(scalar, domain);
    }

    /// <summary>d·G.</summary>
    public static ECPublicKeyParameters PublicKeyOf(ECPrivateKeyParameters privateKey)
    {
        var domain = DomainOf(CurveOf(privateKey.Parameters));
        return new ECPublicKeyParameters(domain.G.Multiply(privateKey.D).Normalize(), domain);
    }

    internal static ECDomainParameters DomainOf(string curve) => curve switch
    {
        P256 => P256Domain,
        Secp256k1 => Secp256k1Domain,
        _ => throw new JoseException(JoseError.UnsupportedKey, "curve " + JoseException.Quote(curve) + "; the SDK supports P-256 and secp256k1"),
    };

    // By parameters, not by instance: any spelling of the same curve is recognised.
    internal static string CurveOf(ECDomainParameters p)
    {
        foreach (var (name, known) in new[] { (P256, P256Domain), (Secp256k1, Secp256k1Domain) })
        {
            if (p.Curve.Field.Characteristic.Equals(known.Curve.Field.Characteristic) && p.N.Equals(known.N)) return name;
        }
        throw new JoseException(JoseError.UnsupportedKey, "the SDK supports ECDSA keys on P-256 and secp256k1");
    }

    /// <summary>
    /// Checks a public key and moves it onto the canonical curve: another key type or curve is
    /// UnsupportedKey; a null key or a point off the curve is BadKey.
    /// </summary>
    internal static (string Curve, ECPublicKeyParameters Key) Check(AsymmetricKeyParameter? key)
    {
        if (key == null) throw new JoseException(JoseError.BadKey, "nil key");
        if (key is not ECPublicKeyParameters ec)
            throw new JoseException(JoseError.UnsupportedKey, "key type " + key.GetType().Name + "; the SDK supports EC public keys on P-256 or secp256k1");
        var curve = CurveOf(ec.Parameters);
        if (ec.Q.IsInfinity) throw new JoseException(JoseError.BadKey, "point at infinity");
        var q = ec.Q.Normalize();
        return (curve, FromCoordinates(curve, q.AffineXCoord.ToBigInteger(), q.AffineYCoord.ToBigInteger()));
    }

    internal static ECPublicKeyParameters FromCoordinates(string curve, BigInteger x, BigInteger y)
    {
        var domain = DomainOf(curve);
        try
        {
            return new ECPublicKeyParameters(domain.Curve.ValidatePoint(x, y), domain);
        }
        catch (ArgumentException)
        {
            throw new JoseException(JoseError.BadKey, "point is not on " + curve);
        }
    }

    internal static string AlgOf(string curve) => curve == P256 ? Jws.ES256 : Jws.ES256K;

    /// <summary>r||s over a digest. secp256k1: RFC 6979 and low-S, as Go; P-256: random nonce.</summary>
    internal static byte[] Sign(ECPrivateKeyParameters key, byte[] digest)
    {
        var k1 = CurveOf(key.Parameters) == Secp256k1;
        var signer = k1 ? new ECDsaSigner(new HMacDsaKCalculator(new Sha256Digest())) : new ECDsaSigner();
        signer.Init(true, key);
        var rs = signer.GenerateSignature(digest);
        var n = key.Parameters.N;
        var s = k1 && rs[1].CompareTo(n.ShiftRight(1)) > 0 ? n.Subtract(rs[1]) : rs[1];
        var result = new byte[64];
        var r = rs[0].ToByteArrayUnsigned();
        var sBytes = s.ToByteArrayUnsigned();
        r.CopyTo(result, 32 - r.Length);
        sBytes.CopyTo(result, 64 - sBytes.Length);
        return result;
    }

    /// <summary>Verifies a 64-byte r||s; high-S is accepted, r or s outside [1, n-1] is not.</summary>
    internal static bool Verify(ECPublicKeyParameters key, byte[] digest, byte[] signature)
    {
        var r = new BigInteger(1, signature, 0, 32);
        var s = new BigInteger(1, signature, 32, 32);
        var n = key.Parameters.N;
        if (r.SignValue == 0 || s.SignValue == 0 || r.CompareTo(n) >= 0 || s.CompareTo(n) >= 0) return false;
        var verifier = new ECDsaSigner();
        verifier.Init(false, key);
        return verifier.VerifySignature(digest, r, s);
    }
}
