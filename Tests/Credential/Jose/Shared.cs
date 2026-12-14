using System.Text;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math.EC;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Org.BouncyCastle.Security;
using Pila.CredentialSdk.DidComm.Credential.Jose;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Jose;

internal sealed record Pair(ECPrivateKeyParameters Priv, ECPublicKeyParameters Pub, IJwsSigner Signer);

internal static class Shared
{
    // d = 0x0102..20, the key the Go vector generator uses.
    public static Pair Fixed(string curve)
    {
        var d = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
        var priv = EcKeys.PrivateKey(curve, d);
        return new Pair(priv, EcKeys.PublicKeyOf(priv), JwsSigner.PrivateKey(priv));
    }

    public static Pair New(string curve)
    {
        var bytes = new byte[32];
        new SecureRandom().NextBytes(bytes);
        bytes[0] &= 0x7f;
        var priv = EcKeys.PrivateKey(curve, bytes);
        return new Pair(priv, EcKeys.PublicKeyOf(priv), JwsSigner.PrivateKey(priv));
    }

    public static ECPublicKeyParameters P384()
    {
        var curve = Org.BouncyCastle.Asn1.Sec.SecNamedCurves.GetByName("secp384r1");
        var generator = new ECKeyPairGenerator();
        generator.Init(new ECKeyGenerationParameters(new ECDomainParameters(curve.Curve, curve.G, curve.N, curve.H), new SecureRandom()));
        return (ECPublicKeyParameters)generator.GenerateKeyPair().Public;
    }

    public static Ed25519PublicKeyParameters Ed25519() => new Ed25519PrivateKeyParameters(new SecureRandom()).GeneratePublicKey();

    // The same p and n as P-256 with another b: recognised as P-256, but its points are not on it.
    public static ECPublicKeyParameters OffCurve()
    {
        var c = SecNamedCurves.GetByName("secp256r1");
        var p = c.Curve.Field.Characteristic;
        var x = c.G.AffineXCoord.ToBigInteger();
        var y = c.G.AffineYCoord.ToBigInteger().Add(BigInteger.One);
        var a = c.Curve.A.ToBigInteger();
        var b = y.Multiply(y).Subtract(x.Pow(3)).Subtract(a.Multiply(x)).Mod(p);
        var curve = new FpCurve(p, a, b, c.N, c.H);
        return new ECPublicKeyParameters(curve.CreatePoint(x, y), new ECDomainParameters(curve, curve.CreatePoint(x, y), c.N, c.H));
    }

    public static byte[] Utf8(string s) => Encoding.UTF8.GetBytes(s);

    public static string Text(object? v) => Encoding.UTF8.GetString(JoseJson.Encode(v));

    public static string Seg(string s) => JoseJson.EncodeSegment(Utf8(s));

    public static Dictionary<string, object?> Obj(string json) => JoseJson.DecodeObject(Utf8(json));

    public static JoseException Throws(JoseError code, Action action)
    {
        var e = Assert.Throws<JoseException>(action);
        Assert.True(e.Is(code), $"want {code}, got {e.Message}");
        return e;
    }

    public static async Task<JoseException> ThrowsAsync(JoseError code, Func<Task> action)
    {
        var e = await Assert.ThrowsAsync<JoseException>(action);
        Assert.True(e.Is(code), $"want {code}, got {e.Message}");
        return e;
    }
}
