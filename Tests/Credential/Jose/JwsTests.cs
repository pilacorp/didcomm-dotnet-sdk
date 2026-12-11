using System.Security.Cryptography;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math.EC;
using Pila.CredentialSdk.DidComm.Credential.Jose;
using Xunit;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using static Pila.CredentialSdk.DidComm.Tests.Credential.Jose.Shared;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Jose;

public class JwsTests
{
    private static readonly byte[] Payload = Utf8("{\"iss\":\"https://issuer.example\"}");

    private static Task<string> Sign(Pair k, Dictionary<string, object?>? header = null, byte[]? payload = null) =>
        Jws.SignAsync(k.Signer, k.Pub, header, payload ?? Payload);

    private static string WithSignature(string token, byte[] sig) => token[..(token.LastIndexOf('.') + 1)] + JoseJson.EncodeSegment(sig);

    private static byte[] SignatureOf(string token) => JoseJson.DecodeSegment(token.Split('.')[2]);

    [Theory] // JO-028, JO-029, JO-030, JO-049, JO-062
    [InlineData(EcKeys.P256, "ES256")]
    [InlineData(EcKeys.Secp256k1, "ES256K")]
    public async Task RoundTrip(string curve, string alg)
    {
        var k = New(curve);
        Assert.Equal(alg, k.Signer.Alg);
        var token = await Sign(k, new() { ["typ"] = "example+jwt", ["kid"] = "k1" });
        var (header, payload) = Jws.Verify(token, k.Pub);
        Assert.Equal((alg, "example+jwt", "k1"), (header.Alg, header.Typ, header.Kid));
        Assert.Equal(Payload, payload);
        Assert.Equal(64, SignatureOf(token).Length);
        Jws.Verify(token, k.Pub, Array.Empty<string>());
        var empty = await Jws.SignAsync(k.Signer, k.Pub, null, null);
        Assert.Equal("", empty.Split('.')[1]);
        Assert.Empty(Jws.Verify(empty, k.Pub).Payload);
    }

    [Theory] // interop: tokens signed by Go
    [InlineData(EcKeys.P256, "ES256")]
    [InlineData(EcKeys.Secp256k1, "ES256K")]
    public async Task GoTokenVerifiesAndEs256kBytesMatch(string curve, string alg)
    {
        var vector = GoVectorTests.Load().GetProperty("vectors").GetProperty(alg);
        var token = vector.GetProperty("token").GetString()!;
        var k = Fixed(curve);
        Assert.Equal(Text(Obj(vector.GetProperty("jwk").GetRawText())), Text(Jwk.FromPublicKey(k.Pub)));
        var (header, payload) = Jws.Verify(token, k.Pub);
        var ours = await Jws.SignAsync(k.Signer, k.Pub, new Dictionary<string, object?>
        {
            ["typ"] = "dc+sd-jwt",
            ["kid"] = "<k&é>\u2028",
            ["z"] = new List<object?> { 1.5, 1e21, 1e-7, 5L, true, null },
        }, payload);
        Assert.Equal(token[..token.LastIndexOf('.')], ours[..ours.LastIndexOf('.')]);
        // secp256k1 is deterministic (RFC 6979, low-S), so the whole token is Go's.
        if (alg == Jws.ES256K) Assert.Equal(token, ours);
        Assert.Equal("dc+sd-jwt", header.Typ);
    }

    [Fact] // JO-031, JO-032, JO-046
    public async Task HeaderAlgMustMatch()
    {
        var k = New(EcKeys.P256);
        foreach (var alg in new object[] { "ES256K", "RS256", "none", "", 5 })
            await ThrowsAsync(JoseError.InvalidArgument, () => Sign(k, new() { ["alg"] = alg }));
        await Sign(k, new() { ["alg"] = "ES256" });
        var header = new Dictionary<string, object?> { ["kid"] = "x" };
        await Sign(k, header);
        Assert.Single(header);
    }

    private sealed class Spy(string alg, Func<byte[], Task<byte[]>>? answer = null) : IJwsSigner
    {
        public int Calls;
        public string Alg => alg;
        public Task<byte[]> SignAsync(byte[] signingInput, CancellationToken cancellationToken = default)
        {
            Calls++;
            cancellationToken.ThrowIfCancellationRequested();
            return answer?.Invoke(signingInput) ?? Task.FromResult(new byte[64]);
        }
    }

    [Fact] // JO-033..JO-036, JO-038, JO-039, JO-040, JO-072, JO-073
    public async Task SignRejectsBeforeSigning()
    {
        var k = New(EcKeys.P256);
        var spy = new Spy("ES256");
        await ThrowsAsync(JoseError.BadKey, () => Jws.SignAsync(spy, null!, null, Payload));
        await ThrowsAsync(JoseError.BadKey, () => Jws.SignAsync(spy, OffCurve(), null, Payload));
        foreach (var key in new Org.BouncyCastle.Crypto.AsymmetricKeyParameter[] { P384(), Ed25519() })
        {
            var e = await ThrowsAsync(JoseError.UnsupportedKey, () => Jws.SignAsync(spy, key, null, Payload));
            Assert.False(e.Is(JoseError.BadKey));
        }
        var rs = new Spy("RS256");
        await ThrowsAsync(JoseError.UnsupportedAlg, () => Jws.SignAsync(rs, k.Pub, null, Payload));
        var es256k = new Spy("ES256K");
        await ThrowsAsync(JoseError.AlgKeyMismatch, () => Jws.SignAsync(es256k, k.Pub, null, Payload));
        foreach (var header in new Dictionary<string, object?>[] { new() { ["crit"] = new List<object?>() }, new() { ["b64"] = true }, new() { ["b64"] = false } })
            await ThrowsAsync(JoseError.UnsupportedHeader, () => Jws.SignAsync(spy, k.Pub, header, Payload));

        object? deep = 1;
        for (var i = 0; i < 64; i++) deep = new List<object?> { deep };
        using var dup = System.Text.Json.JsonDocument.Parse("{\"a\":1,\"a\":2}");
        foreach (var bad in new object?[] { deep, dup.RootElement, new string('a', 65536), double.NaN })
        {
            var e = await ThrowsAsync(JoseError.InvalidArgument, () => Jws.SignAsync(spy, k.Pub, new Dictionary<string, object?> { ["x"] = bad }, Payload));
            Assert.False(e.Is(JoseError.Malformed));
        }
        await ThrowsAsync(JoseError.InvalidArgument, () => Jws.SignAsync(null!, k.Pub, null, Payload));
        Assert.Equal(0, spy.Calls + rs.Calls + es256k.Calls);

        var token = await Sign(k);
        Throws(JoseError.BadKey, () => Jws.Verify(token, null!));
        Throws(JoseError.BadKey, () => Jws.Verify(token, OffCurve()));
        Throws(JoseError.UnsupportedKey, () => Jws.Verify(token, P384()));
        Throws(JoseError.UnsupportedKey, () => Jws.Verify(token, Ed25519()));
    }

    [Fact] // JO-037
    public async Task HeaderIsNotHtmlEscaped()
    {
        var token = await Sign(New(EcKeys.P256), new() { ["kid"] = "<b>&" });
        Assert.Equal("{\"alg\":\"ES256\",\"kid\":\"<b>&\"}", System.Text.Encoding.UTF8.GetString(JoseJson.DecodeSegment(token.Split('.')[0])));
    }

    [Theory] // JO-041, JO-042
    [InlineData(EcKeys.P256)]
    [InlineData(EcKeys.Secp256k1)]
    public async Task SelfCheck(string curve)
    {
        var k = New(curve);
        var other = New(curve);
        var n = Org.BouncyCastle.Asn1.Sec.SecNamedCurves.GetByName(curve == EcKeys.P256 ? "secp256r1" : "secp256k1").N.ToByteArrayUnsigned();
        var good = SignatureOf(await Sign(k));
        var answers = new List<Func<byte[], byte[]>>
        {
            input => SignatureOf(Jws.SignAsync(other.Signer, other.Pub, null, Payload).Result),
            _ => new byte[] { 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01 },
            _ => good[..63],
            _ => good.Append((byte)27).ToArray(),
            _ => Array.Empty<byte>(),
            _ => new byte[32].Concat(good[32..]).ToArray(),
            _ => good[..32].Concat(n).ToArray(),
            _ => null!,
        };
        foreach (var answer in answers)
        {
            var signer = new Spy(k.Signer.Alg, input => Task.FromResult(answer(input)));
            var e = await ThrowsAsync(JoseError.SelfCheck, () => Jws.SignAsync(signer, k.Pub, null, Payload));
            Assert.False(e.Is(JoseError.BadSignature));
        }
    }

    [Theory] // JO-043: high-S kept byte for byte and accepted
    [InlineData(EcKeys.P256, "secp256r1")]
    [InlineData(EcKeys.Secp256k1, "secp256k1")]
    public async Task HighSIsKept(string curve, string name)
    {
        var k = New(curve);
        var n = SecNamedCurves.GetByName(name).N;
        byte[]? sent = null;
        var high = new Spy(k.Signer.Alg, async input =>
        {
            var sig = await k.Signer.SignAsync(input);
            var s = new BigInteger(1, sig, 32, 32);
            if (s.CompareTo(n.ShiftRight(1)) <= 0) s = n.Subtract(s);
            var bytes = s.ToByteArrayUnsigned();
            sent = sig[..32].Concat(new byte[32 - bytes.Length]).Concat(bytes).ToArray();
            return sent;
        });
        var token = await Jws.SignAsync(high, k.Pub, null, Payload);
        Assert.Equal(sent, SignatureOf(token));
        Jws.Verify(token, k.Pub);
    }

    [Fact] // JO-044, JO-045
    public async Task SignerFailure()
    {
        var k = New(EcKeys.P256);
        var boom = new InvalidOperationException("kms down");
        var e = await ThrowsAsync(JoseError.SignerFailed, () => Jws.SignAsync(new Spy("ES256", _ => throw boom), k.Pub, null, Payload));
        Assert.Same(boom, e.InnerException);
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        e = await ThrowsAsync(JoseError.SignerFailed, () => Jws.SignAsync(new Spy("ES256"), k.Pub, null, Payload, cancelled.Token));
        Assert.IsAssignableFrom<OperationCanceledException>(e.InnerException);
    }

    [Fact] // JO-047, JO-048
    public async Task DigestSigner()
    {
        var k = Fixed(EcKeys.Secp256k1);
        byte[]? digest = null;
        var signer = JwsSigner.Digest("ES256K", async (d, ct) =>
        {
            digest = d;
            // Go's answer for the same key: RFC 6979 low-S.
            return SignatureOf(await Sign(k));
        });
        var token = await Jws.SignAsync(signer, k.Pub, null, Payload);
        Assert.Equal(SHA256.HashData(Utf8(token[..token.LastIndexOf('.')])), digest);
        Throws(JoseError.UnsupportedAlg, () => JwsSigner.Digest("RS256", (d, ct) => Task.FromResult(d)));
        Throws(JoseError.InvalidArgument, () => JwsSigner.Digest("ES256", null!));
    }

    [Fact] // JO-050, JO-051
    public void PrivateKeySignerRejects()
    {
        Throws(JoseError.UnsupportedKey, () => JwsSigner.PrivateKey(new Ed25519PrivateKeyParameters(new byte[32])));
        var p384 = SecNamedCurves.GetByName("secp384r1");
        Throws(JoseError.UnsupportedKey, () => JwsSigner.PrivateKey(new ECPrivateKeyParameters(BigInteger.One, new ECDomainParameters(p384.Curve, p384.G, p384.N, p384.H))));
        Throws(JoseError.BadKey, () => JwsSigner.PrivateKey(null));
        Throws(JoseError.BadKey, () => EcKeys.PrivateKey(EcKeys.P256, new byte[32]));
        Throws(JoseError.BadKey, () => EcKeys.PrivateKey(EcKeys.P256, Enumerable.Repeat((byte)0xff, 32).ToArray()));
    }

    [Theory] // JO-053..JO-061, JO-063
    [InlineData("a.b", JoseError.Malformed)]
    [InlineData("a.b.c.d", JoseError.Malformed)]
    [InlineData(".e30.", JoseError.Malformed)]
    [InlineData("eyJhbGciOiJFUzI1NiJ9.e30.AA\n", JoseError.Malformed)]
    public void VerifyMalformed(string token, JoseError want) => Throws(want, () => Jws.Verify(token, New(EcKeys.P256).Pub));

    [Fact]
    public async Task VerifyRules()
    {
        var k = New(EcKeys.P256);
        Throws(JoseError.Malformed, () => Jws.Verify(Seg("{\"alg\":\"ES256\",\"x\":\"" + new string('a', 65536) + "\"}") + ".e30.", k.Pub));
        Throws(JoseError.Malformed, () => Jws.Verify(new string('.', 1 << 20), k.Pub));
        foreach (var alg in new[] { "none", "HS256", "RS256", "PS256", "EdDSA", "ES384" })
        {
            var e = Throws(JoseError.AlgNotAllowed, () => Jws.Verify(Seg($"{{\"alg\":\"{alg}\"}}") + ".e30.", k.Pub));
            Assert.False(e.Is(JoseError.UnsupportedAlg));
            Assert.Contains("ES256 and ES256K", e.Message);
        }
        Throws(JoseError.UnsupportedAlg, () => Jws.Verify("not a token", k.Pub, new[] { "ES256", "RS256" }));
        var token = await Sign(k);
        Throws(JoseError.AlgNotAllowed, () => Jws.Verify(token, k.Pub, new[] { "ES256K" }));
        var k1 = New(EcKeys.Secp256k1);
        Throws(JoseError.AlgKeyMismatch, () => Jws.Verify(token, k1.Pub));
        var token1 = await Sign(k1);
        Throws(JoseError.AlgKeyMismatch, () => Jws.Verify(token1, k.Pub));
    }

    [Fact] // JO-064, JO-065, JO-066, JO-070, JO-071
    public async Task VerifySignatureChecks()
    {
        var k = New(EcKeys.P256);
        var attacker = New(EcKeys.P256);
        var forged = await Sign(attacker, new() { ["jwk"] = Jwk.FromPublicKey(attacker.Pub), ["jku"] = "https://evil.example", ["x5u"] = "u", ["x5c"] = new List<object?>() });
        Throws(JoseError.BadSignature, () => Jws.Verify(forged, k.Pub));
        var token = await Sign(k);
        var sig = SignatureOf(token);
        var n = SecNamedCurves.GetByName("secp256r1").N.ToByteArrayUnsigned();
        foreach (var bad in new[]
        {
            sig.Append((byte)0).ToArray(), sig[..32].Append((byte)0).Concat(sig[32..]).ToArray(), sig[..63], Array.Empty<byte>(),
            new byte[] { 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01 },
            new byte[32].Concat(sig[32..]).ToArray(), sig[..32].Concat(n).ToArray(),
        })
            Throws(JoseError.BadSignature, () => Jws.Verify(WithSignature(token, bad), k.Pub));
        var parts = token.Split('.');
        Throws(JoseError.BadSignature, () => Jws.Verify($"{parts[0]}.{Seg("{ \"iss\":\"https://issuer.example\"}")}.{parts[2]}", k.Pub));
        Throws(JoseError.BadSignature, () => Jws.Verify(token, attacker.Pub));
    }

    // JO-067, JO-068: a signature with r = 1 or s = 1 built from a chosen public key, then n added to it.
    [Fact]
    public void Secp256k1DoesNotReduceModN()
    {
        var c = SecNamedCurves.GetByName("secp256k1");
        var domain = new ECDomainParameters(c.Curve, c.G, c.N, c.H);
        var signingInput = Seg("{\"alg\":\"ES256K\"}") + ".e30";
        var e = new BigInteger(1, SHA256.HashData(Utf8(signingInput)));
        // Q = r^-1 (s R - e G) makes (r, s) valid for R = a point with x(R) mod n = r.
        string Token(BigInteger r, BigInteger s) => signingInput + "." + JoseJson.EncodeSegment(Pad(r).Concat(Pad(s)).ToArray());
        static byte[] Pad(BigInteger v)
        {
            var b = v.ToByteArrayUnsigned();
            return new byte[32 - b.Length].Concat(b).ToArray();
        }
        ECPublicKeyParameters Key(BigInteger r, BigInteger s, ECPoint point) =>
            new(point.Multiply(s).Subtract(c.G.Multiply(e)).Multiply(r.ModInverse(c.N)).Normalize(), domain);

        // s = 1: take R = G, r = x(G) mod n.
        var rG = c.G.Normalize().AffineXCoord.ToBigInteger().Mod(c.N);
        var key = Key(rG, BigInteger.One, c.G);
        Jws.Verify(Token(rG, BigInteger.One), key);
        Throws(JoseError.BadSignature, () => Jws.Verify(Token(rG, c.N.Add(BigInteger.One)), key));

        // r = 1: the point with x = 1 is on secp256k1.
        var one = c.Curve.DecodePoint(new byte[] { 2 }.Concat(Pad(BigInteger.One)).ToArray());
        var sValue = BigInteger.ValueOf(7);
        key = Key(BigInteger.One, sValue, one);
        Jws.Verify(Token(BigInteger.One, sValue), key);
        Throws(JoseError.BadSignature, () => Jws.Verify(Token(c.N.Add(BigInteger.One), sValue), key));
    }

    [Fact] // JO-069: RFC 7515 A.3
    public void Rfc7515AppendixA3()
    {
        var key = Jwk.ToPublicKey(Obj("{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU\",\"y\":\"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0\"}"));
        const string token = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";
        var (header, payload) = Jws.Verify(token, key);
        Assert.Equal("ES256", header.Alg);
        Assert.Equal("{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}", System.Text.Encoding.UTF8.GetString(payload));
        var sig = SignatureOf(token);
        sig[10] ^= 1;
        Throws(JoseError.BadSignature, () => Jws.Verify(WithSignature(token, sig), key));
    }

    [Fact] // JO-074
    public void UnverifiedReads()
    {
        var token = Seg("{\"alg\":\"none\",\"kid\":\"k\"}") + "." + Seg("{\"iss\":\"i\"}") + ".";
        Assert.Equal("k", Jws.UnverifiedHeader(token).Kid);
        Assert.Equal("{\"iss\":\"i\"}", System.Text.Encoding.UTF8.GetString(Jws.UnverifiedPayload(token)));
        Throws(JoseError.Malformed, () => Jws.UnverifiedHeader("a.b"));
        Throws(JoseError.Malformed, () => Jws.UnverifiedPayload(Seg("{\"alg\":\"ES256\"}") + ".e30"));
    }

    [Theory] // JO-075, JO-076, JO-077
    [InlineData("kb+jwt", "application/kb+jwt", true)]
    [InlineData("APPLICATION/KB+JWT", "kb+jwt", true)]
    [InlineData("Kb+Jwt", "kb+jwt", true)]
    [InlineData("text/kb+jwt", "kb+jwt", false)]
    [InlineData("kb+jwt ", "kb+jwt", false)]
    [InlineData("kb+jwt;x=1", "kb+jwt", false)]
    [InlineData("kb+jwt", "kb+jwt;x=1", false)]
    [InlineData("\u212Ab+jwt", "kb+jwt", false)]
    [InlineData("", "kb+jwt", false)]
    [InlineData("kb+jwt", "", false)]
    [InlineData(null, "kb+jwt", false)]
    [InlineData(5, "5", false)]
    public void TypIs(object? typ, string want, bool match)
    {
        var header = new JwsHeader();
        if (typ != null) header["typ"] = typ;
        Assert.Equal(match, header.TypIs(want));
    }
}
