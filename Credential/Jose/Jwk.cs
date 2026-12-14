using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

namespace Pila.CredentialSdk.DidComm.Credential.Jose;

/// <summary>EC public key to and from JWK, as Go's jose/jwk. Errors are BadJwk or UnsupportedKey, never both.</summary>
public static class Jwk
{
    public static ECPublicKeyParameters ToPublicKey(IReadOnlyDictionary<string, object?>? jwk)
    {
        if (jwk == null) throw Bad("nil JWK");
        if (jwk.ContainsKey("d")) throw Bad("JWK carries a private key (d)");
        if (Get("kty") is not string kty) throw Bad("kty is missing or not a string");
        if (kty != "EC") throw new JoseException(JoseError.UnsupportedKey, $"kty {JoseException.Quote(kty)}; the SDK supports kty EC on P-256 and secp256k1");
        if (Get("crv") is not string crv) throw Bad("crv is missing or not a string");
        EcKeys.DomainOf(crv); // UnsupportedKey for any other curve
        // RFC 8812 §3.2 checks, secp256k1 only; P-256 does not read these members.
        if (crv == EcKeys.Secp256k1)
        {
            if (jwk.TryGetValue("alg", out var alg) && alg is not Jws.ES256K) throw Bad("alg of a secp256k1 key must be ES256K");
            if (jwk.TryGetValue("use", out var use) && use is not "sig") throw Bad("use of a secp256k1 key must be sig");
            if (jwk.TryGetValue("key_ops", out var ops) && !(ops is List<object?> list && list.Any(o => o is "verify")))
                throw Bad("key_ops of a secp256k1 key must be an array including verify");
        }
        var x = Coordinate("x");
        var y = Coordinate("y");
        try
        {
            return EcKeys.FromCoordinates(crv, x, y);
        }
        catch (JoseException e)
        {
            throw Bad(e.Message);
        }

        object? Get(string name) => jwk.TryGetValue(name, out var v) ? v : null;

        BigInteger Coordinate(string name)
        {
            if (Get(name) is not string s) throw Bad(name + " must be a string");
            byte[] b;
            try
            {
                b = JoseJson.DecodeSegment(s);
            }
            catch (JoseException e)
            {
                throw Bad(name + ": " + e.Message);
            }
            // No stripped leading zeros: one key has one JWK.
            if (b.Length != 32) throw Bad($"{name} must be 32 bytes, got {b.Length}");
            return new BigInteger(1, b);
        }
    }

    /// <summary>Writes kty, crv, x and y only, coordinates padded to 32 bytes.</summary>
    public static Dictionary<string, object?> FromPublicKey(AsymmetricKeyParameter? key)
    {
        string curve;
        ECPublicKeyParameters ec;
        try
        {
            (curve, ec) = EcKeys.Check(key);
        }
        catch (JoseException e) when (e.Code == JoseError.BadKey)
        {
            throw Bad(e.Message);
        }
        var point = ec.Q.GetEncoded(false); // 04 || X(32) || Y(32)
        return new Dictionary<string, object?>
        {
            ["kty"] = "EC",
            ["crv"] = curve,
            ["x"] = JoseJson.EncodeSegment(point[1..33]),
            ["y"] = JoseJson.EncodeSegment(point[33..]),
        };
    }

    private static JoseException Bad(string message) => new(JoseError.BadJwk, message);
}
