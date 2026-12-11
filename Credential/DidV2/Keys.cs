using System.Security.Cryptography;
using Org.BouncyCastle.Asn1.Sec;
using BcBigInt = Org.BouncyCastle.Math.BigInteger;

namespace Pila.CredentialSdk.DidComm.Credential.DidV2;

public static class DidKeys
{
    /// <summary>A new secp256k1 key pair (no P-256 key).</summary>
    public static DidKeyPair GenerateEcdsaKeyPair()
    {
        var n = SecNamedCurves.GetByName("secp256k1").N;
        while (true)
        {
            var d = RandomNumberGenerator.GetBytes(32);
            var k = new BcBigInt(1, d);
            if (k.SignValue != 0 && k.CompareTo(n) < 0) return FromScalar(d, withP256: false);
        }
    }

    /// <summary>One scalar drawn on P-256, so it is also valid on secp256k1: n(P-256) &lt; n(secp256k1).</summary>
    public static DidKeyPair GenerateDualCurveKeyPair()
    {
        using var p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return FromScalar(Hex.Pad32(p256.ExportParameters(true).D!), withP256: true);
    }

    internal static DidKeyPair FromScalar(byte[] scalar, bool withP256)
    {
        var d = new BcBigInt(1, scalar);
        var pubHex = Hex.ToHex(SecNamedCurves.GetByName("secp256k1").G.Multiply(d).Normalize().GetEncoded(true));
        var pair = new DidKeyPair
        {
            PrivateKeyHex = Hex.ToHex(scalar),
            PublicKeyHex = pubHex,
            Address = EthCrypto.AddressFromPublicKeyHex(pubHex)
        };
        if (!withP256) return pair;
        var xy = SecNamedCurves.GetByName("secp256r1").G.Multiply(d).Normalize().GetEncoded(false);
        pair.P256PublicKeyXy = new P256Xy { X = Hex.ToHex(xy[1..33], prefix: false), Y = Hex.ToHex(xy[33..], prefix: false) };
        return pair;
    }
}
