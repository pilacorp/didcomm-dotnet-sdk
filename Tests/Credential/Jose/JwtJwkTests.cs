using Pila.CredentialSdk.DidComm.Credential.Jose;
using Xunit;
using static Pila.CredentialSdk.DidComm.Tests.Credential.Jose.Shared;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Jose;

public class JwtJwkTests
{
    private static DateTimeOffset At(long seconds) => DateTimeOffset.FromUnixTimeSeconds(seconds);

    [Fact] // JO-078..JO-082
    public void NumericDates()
    {
        Assert.Equal(At(1700000000).AddMilliseconds(500), Jwt.NumericDate(new JsonNumber("1700000000.5")));
        Assert.Equal(At(5), Jwt.NumericDate(5));
        Assert.Equal(At(5), Jwt.NumericDate(5L));
        Assert.Equal(At(5), Jwt.NumericDate(5d));
        Assert.Equal(DateTimeOffset.MaxValue, Jwt.NumericDate(new JsonNumber("1e15")));
        Assert.Equal(DateTimeOffset.MinValue, Jwt.NumericDate(new JsonNumber("-1e15")));
        Assert.Equal(DateTimeOffset.MinValue, Jwt.NumericDate(new JsonNumber("-9223372028741760000")));
        foreach (var bad in new object?[] { "5", new JsonNumber("abc"), double.NaN, double.PositiveInfinity, new JsonNumber("9223372036854775807"), 5f, true, null })
            Throws(JoseError.Malformed, () => Jwt.NumericDate(bad));
        var e = Throws(JoseError.Malformed, () => Jwt.NumericDate(new JsonNumber("1" + new string('0', 500))));
        Assert.DoesNotContain(new string('0', 100), e.Message);
        Assert.Null(Jwt.DateClaim(Obj("{}"), "exp"));
        Throws(JoseError.Malformed, () => Jwt.DateClaim(Obj("{\"exp\":null}"), "exp"));
    }

    [Fact] // JO-083..JO-087
    public void ExpNbf()
    {
        var skew = TimeSpan.FromSeconds(10);
        Jwt.CheckExpNbf(Obj("{}"), At(100));
        var exp = Obj("{\"exp\":100}");
        Jwt.CheckExpNbf(exp, At(109), skew);
        Throws(JoseError.Expired, () => Jwt.CheckExpNbf(exp, At(110), skew));
        Throws(JoseError.Expired, () => Jwt.CheckExpNbf(exp, At(100)));
        var nbf = Obj("{\"nbf\":100}");
        Jwt.CheckExpNbf(nbf, At(90), skew);
        Throws(JoseError.NotYetValid, () => Jwt.CheckExpNbf(nbf, At(89), skew));
        Throws(JoseError.Malformed, () => Jwt.CheckExpNbf(Obj("{\"exp\":\"100\"}"), At(1)));
        // exp is checked before nbf is read.
        Throws(JoseError.Expired, () => Jwt.CheckExpNbf(Obj("{\"exp\":1,\"nbf\":\"x\"}"), At(100)));
        Throws(JoseError.InvalidArgument, () => Jwt.CheckExpNbf(exp, At(1), TimeSpan.FromTicks(-1)));
        Throws(JoseError.InvalidArgument, () => Jwt.CheckExpNbf(exp, At(1), TimeSpan.MinValue));
        // Far-off dates and a huge skew neither wrap nor throw.
        Jwt.CheckExpNbf(Obj("{\"exp\":1e15}"), At(100), TimeSpan.Zero);
        Jwt.CheckExpNbf(Obj("{\"exp\":1,\"nbf\":1e15}"), At(100), TimeSpan.MaxValue);
        Throws(JoseError.NotYetValid, () => Jwt.CheckExpNbf(Obj("{\"nbf\":1e15}"), At(100)));
    }

    [Theory] // JO-088..JO-093
    [InlineData("{}", "a", null)]
    [InlineData("{\"aud\":[\"x\",\"a\"]}", "a", null)]
    [InlineData("{\"aud\":\"a\"}", "a", null)]
    [InlineData("{\"aud\":\"b\"}", "a", JoseError.Audience)]
    [InlineData("{\"aud\":[]}", "a", JoseError.Audience)]
    [InlineData("{\"aud\":\"\"}", "", JoseError.Audience)]
    [InlineData("{\"aud\":\"A\"}", "a", JoseError.Audience)]
    [InlineData("{\"aud\":[\"a\",1]}", "a", JoseError.Malformed)]
    [InlineData("{\"aud\":{}}", "a", JoseError.Malformed)]
    [InlineData("{\"aud\":null}", "a", JoseError.Malformed)]
    public void Aud(string claims, string audience, JoseError? want)
    {
        if (want == null) Jwt.CheckAud(Obj(claims), audience);
        else Throws(want.Value, () => Jwt.CheckAud(Obj(claims), audience));
    }

    [Theory] // JO-094, JO-095
    [InlineData(EcKeys.P256)]
    [InlineData(EcKeys.Secp256k1)]
    public void JwkRoundTrip(string curve)
    {
        var k = New(curve);
        var jwk = Jwk.FromPublicKey(k.Pub);
        Assert.Equal(new[] { "crv", "kty", "x", "y" }, jwk.Keys.Order());
        Assert.Equal(curve, jwk["crv"]);
        Assert.Equal(k.Pub.Q, Jwk.ToPublicKey(jwk).Q);
    }

    [Fact] // JO-095: recognised by parameters on another curve implementation
    public void ForeignSecp256k1Implementation()
    {
        var c = Org.BouncyCastle.Crypto.EC.CustomNamedCurves.GetByName("secp256k1");
        var key = new Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters(c.G,
            new Org.BouncyCastle.Crypto.Parameters.ECDomainParameters(c.Curve, c.G, c.N, c.H));
        Assert.Equal("secp256k1", Jwk.FromPublicKey(key)["crv"]);
    }

    [Fact] // JO-096..JO-101
    public void JwkLeadingZeroAndBadKeys()
    {
        // Find a key whose x starts with a zero byte.
        var domain = Org.BouncyCastle.Asn1.Sec.SecNamedCurves.GetByName("secp256r1");
        var point = domain.G;
        while (point.Normalize().AffineXCoord.ToBigInteger().BitLength > 248) point = point.Add(domain.G);
        var key = new Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters(point.Normalize(),
            new Org.BouncyCastle.Crypto.Parameters.ECDomainParameters(domain.Curve, domain.G, domain.N, domain.H));
        var jwk = Jwk.FromPublicKey(key);
        var x = JoseJson.DecodeSegment((string)jwk["x"]!);
        Assert.Equal((32, 0), (x.Length, x[0]));
        Jwk.ToPublicKey(jwk);
        jwk["x"] = JoseJson.EncodeSegment(x[1..]);
        Throws(JoseError.BadJwk, () => Jwk.ToPublicKey(jwk));
        Throws(JoseError.BadJwk, () => Jwk.ToPublicKey(null));
        Throws(JoseError.BadJwk, () => Jwk.FromPublicKey(null));
        Throws(JoseError.BadJwk, () => Jwk.FromPublicKey(OffCurve()));
        Throws(JoseError.UnsupportedKey, () => Jwk.FromPublicKey(P384()));
        Throws(JoseError.UnsupportedKey, () => Jwk.FromPublicKey(Ed25519()));
    }
}
