using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math.EC;
using Pila.CredentialSdk.DidComm.Credential.Jose;
using Xunit;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Jose;

/// <summary>Cases run through Go v1.14.1 with the same input; the expected values are what Go printed.</summary>
public class GoJoseCaseTests
{
    // The raw bytes of Go's json.RawMessage; null is ErrInvalidArgument.
    [Theory] // JO-027
    [InlineData("22FF22", null)]
    [InlineData("7B2261FF223A317D", null)]
    [InlineData("7B2261223A22C0AF227D", null)]
    [InlineData("5B22EDA080225D", null)]
    [InlineData("22C322", null)]
    [InlineData("5B312C7B2262223A5B2278FE79225D7D5D", null)]
    [InlineData("22EFBFBD22", "22EFBFBD22")]
    [InlineData("22C3A922", "22C3A922")]
    [InlineData("225C756438303022", "225C756438303022")]
    [InlineData("22F490808022", null)]
    [InlineData("3165343030", "3165343030")]
    public void RawFragments(string input, string? go)
    {
        var bytes = Convert.FromHexString(input);
        using var document = JsonDocument.Parse(bytes);
        foreach (var raw in new Func<object?>[] { () => document.RootElement, () => JsonNode.Parse(bytes) })
        {
            if (go != null)
            {
                Assert.Equal(go, Convert.ToHexString(JoseJson.Encode(raw())));
                Assert.Equal("7B226B223A" + go + "7D", Convert.ToHexString(JoseJson.Encode(new Dictionary<string, object?> { ["k"] = raw() })));
                continue;
            }
            Assert.Equal(JoseError.InvalidArgument, Assert.Throws<JoseException>(() => JoseJson.Encode(raw())).Code);
            Assert.Equal(JoseError.InvalidArgument,
                Assert.Throws<JoseException>(() => JoseJson.Encode(new Dictionary<string, object?> { ["k"] = raw() })).Code);
        }
    }

    [Fact] // JO-027: whitespace goes, number text, <&> and U+2028 stay
    public void RawFragmentIsOnlyCompacted()
    {
        using var document = JsonDocument.Parse("{ \"a\" : [ 1.50 , \"<&> \u2028\" ] }");
        Assert.Equal("7B2261223A5B312E35302C223C263E20E280A8225D7D", Convert.ToHexString(JoseJson.Encode(document.RootElement)));
    }

    private static readonly string Input = JoseJson.EncodeSegment("{\"alg\":\"ES256K\"}"u8.ToArray()) + ".e30";

    private const string SOne = "Fzma1X7wfdQlyo00YbeoyvXqm0VlvR1XSb2x6ULs5s4 K9p5O0GzQUBVUlwm1i9BwUi-jdb4v1TyOrwHTq5tc6U";
    private const string ROne = "PrsrAKeo7z021WbQEG0DiReSgfJOuHs96iAT7nGDW8E pqLiax7tIgerLoupk2buaHpO4RDAB9kEPFWVzQk__AM";

    // Go built these: a key under which s = 1 (or r = 1) is a valid signature, and the same scalar plus n.
    [Theory] // JO-067, JO-068
    [InlineData(SOne, "eb5mfvncu6xVoGKVzocLBwKb_NstzijZWfKBWxb4F5gAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ", true)]
    [InlineData(SOne, "eb5mfvncu6xVoGKVzocLBwKb_NstzijZWfKBWxb4F5j____________________-uq7c5q9IoDu_0l6M0DZBQg", false)] // s = n+1
    [InlineData(SOne, "eb5mfvncu6xVoGKVzocLBwKb_NstzijZWfKBWxb4F5j____________________-uq7c5q9IoDu_0l6M0DZBQA", true)] // s = n-1
    [InlineData(SOne, "eb5mfvncu6xVoGKVzocLBwKb_NstzijZWfKBWxb4F5gAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", false)] // s = 0
    [InlineData(ROne, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABw", true)] // r = 1
    [InlineData(ROne, "_____________________rqu3OavSKA7v9JejNA2QUIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABw", false)] // r = n+1
    public void ScalarsAreNotReducedModN(string point, string signature, bool go)
    {
        var xy = point.Split(' ');
        var key = Jwk.ToPublicKey(new Dictionary<string, object?> { ["kty"] = "EC", ["crv"] = "secp256k1", ["x"] = xy[0], ["y"] = xy[1] });
        if (go) Jws.Verify(Input + "." + signature, key);
        else Assert.Equal(JoseError.BadSignature, Assert.Throws<JoseException>(() => Jws.Verify(Input + "." + signature, key)).Code);
    }

    private static BigInteger Hex(string s) => new(s, 16);

    // secp256k1 typed in by hand, so nothing is shared with the SDK's curve objects.
    private static ECDomainParameters Own(string order)
    {
        var n = Hex(order);
        var curve = new FpCurve(Hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F"), BigInteger.Zero, BigInteger.ValueOf(7), n,
            BigInteger.One);
        var g = curve.CreatePoint(Hex("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"),
            Hex("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8"));
        return new ECDomainParameters(curve, g, n, BigInteger.One);
    }

    [Fact] // JO-095
    public async Task ForeignCurveSigner()
    {
        var domain = Own("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
        var d = new BigInteger(1, "0123456789abcdef0123456789abcdef"u8.ToArray());
        var publicKey = new ECPublicKeyParameters(domain.G.Multiply(d).Normalize(), domain);
        var jwk = Jwk.FromPublicKey(publicKey);
        Assert.Equal(("secp256k1", "7N5uV7MdUprJRzdzulGushhcxcsk5Fhkz-dYQFyCVHs", "XmrKfyjW_vZ7z4o08E88TAfrvxqaqgpFmyv0wBz_bvE"),
            ((string)jwk["crv"]!, (string)jwk["x"]!, (string)jwk["y"]!));
        var signer = JwsSigner.PrivateKey(new ECPrivateKeyParameters(d, domain));
        var token = await Jws.SignAsync(signer, publicKey, new Dictionary<string, object?> { ["kid"] = "k" }, "{}"u8.ToArray());
        // Byte for byte the token Go signed with its own foreign curve type (RFC 6979, low-S).
        Assert.Equal("eyJhbGciOiJFUzI1NksiLCJraWQiOiJrIn0.e30.O4kPB0LpCc3sAA1SSrwBEyETP1qfLTXNPIlUgRnYktcohMtvQgxYbFp2NZxeN9_-IwUTfhrEVgi26W690-W5JQ",
            token);
        Jws.Verify(token, publicKey);

        var other = Own("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD036413F");
        Assert.Equal(JoseError.UnsupportedKey, Assert.Throws<JoseException>(() => Jwk.FromPublicKey(new ECPublicKeyParameters(other.G, other))).Code);
        Assert.Equal(JoseError.UnsupportedKey, Assert.Throws<JoseException>(() => JwsSigner.PrivateKey(new ECPrivateKeyParameters(d, other))).Code);
    }

    private sealed class Cancelling(IJwsSigner inner, CancellationTokenSource? cancel, bool fail) : IJwsSigner
    {
        public string Alg => inner.Alg;

        public Task<byte[]> SignAsync(byte[] signingInput, CancellationToken cancellationToken = default)
        {
            cancel?.Cancel();
            if (fail) cancellationToken.ThrowIfCancellationRequested();
            return inner.SignAsync(signingInput, cancellationToken);
        }
    }

    [Theory] // JO-045, JO-046: cancelled before or inside the signer, which then gives up or goes on
    [InlineData(false, true, true, false)]
    [InlineData(true, false, true, false)]
    [InlineData(false, true, false, true)]
    [InlineData(true, false, false, true)]
    [InlineData(false, false, false, true)]
    public async Task CancellationAndHeader(bool before, bool inside, bool fail, bool goGivesToken)
    {
        var key = EcKeys.PrivateKey(EcKeys.Secp256k1, "0123456789abcdef0123456789abcdef"u8.ToArray());
        using var source = new CancellationTokenSource();
        if (before) source.Cancel();
        var signer = new Cancelling(JwsSigner.PrivateKey(key), inside ? source : null, fail);
        var header = new Dictionary<string, object?> { ["typ"] = "x" };
        var call = Jws.SignAsync(signer, EcKeys.PublicKeyOf(key), header, "{}"u8.ToArray(), source.Token);
        if (goGivesToken)
        {
            Assert.NotEmpty(await call);
        }
        else
        {
            var e = await Assert.ThrowsAsync<JoseException>(() => call);
            Assert.Equal(JoseError.SignerFailed, e.Code);
            Assert.IsAssignableFrom<OperationCanceledException>(e.InnerException);
        }
        Assert.Equal(new[] { "typ" }, header.Keys);
    }

    [Fact] // JO-046: a refused header is not touched either
    public async Task RefusedHeaderIsUntouched()
    {
        var key = EcKeys.PrivateKey(EcKeys.Secp256k1, [1]);
        var header = new Dictionary<string, object?> { ["alg"] = "ES256", ["typ"] = "x" };
        await Assert.ThrowsAsync<JoseException>(() => Jws.SignAsync(JwsSigner.PrivateKey(key), EcKeys.PublicKeyOf(key), header, null));
        Assert.Equal(new[] { "alg=ES256", "typ=x" }, header.Select(p => $"{p.Key}={p.Value}"));
    }

    [Fact] // JO-A22: Path.String
    public void PathString()
    {
        var x40 = new string('x', 40);
        var e17 = new string('é', 17);
        var x31 = new string('x', 31) + "é";
        var odd = new string([(char)0xa0, (char)0x2028, (char)0x200b]);
        foreach (var (path, go) in new (object?[], string)[]
        {
            ([], "[]"), (["a", 0, "b"], """["a",0,"b"]"""), (["nationalities", 12], """["nationalities",12]"""),
            (["q\"b\\"], """["q\"b\\"]"""), (["é\U0001F600"], "[\"é\U0001F600\"]"),
            (["a\nb\tc\u0001\u007f"], """["a\nb\tc\x01\x7f"]"""), ([odd], """["\u00a0\u2028\u200b"]"""),
            ([x40], $"[\"{x40}\"]"), ([e17], $"[\"{e17}\"]"), ([x31], $"[\"{x31}\"]"), // never cut
            ([-1], "[-1]"), ([1.5], "[float64]"), ([null], "[<nil>]"), ([true], "[bool]"), ([""], """[""]"""),
        })
            Assert.Equal(go, SelectiveDisclosure.FormatPath(path));
    }
}
