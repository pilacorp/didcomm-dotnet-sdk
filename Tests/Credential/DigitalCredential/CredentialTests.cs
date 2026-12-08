using Xunit;
using System.Security.Cryptography;
using System.Text;
using Pila.CredentialSdk.DidComm.Credential.DigitalCredential;
using Pila.CredentialSdk.DidComm.Credential.Jose;
using static Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential.Shared;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential;

public class CredentialTests
{
    private static string HexSha(string s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s))).ToLowerInvariant();

    [Fact] // DC-001, DC-002
    public void SerializeAndHash()
    {
        var jwt = Fixtures.GoCredential.Split('~')[0];
        foreach (var compact in new[] { Fixtures.GoCredential, Fixtures.GoPresentation, jwt + "~" })
        {
            var c = DcCredential.Parse(compact);
            Assert.Equal(compact, c.Serialize());
            Assert.Equal(Fixtures.GoHash, c.Hash());
        }
        // s replaced by n-s still verifies and is another credential with another hash.
        var parts = jwt.Split('.');
        var signature = JoseJson.DecodeSegment(parts[2]);
        var n = Org.BouncyCastle.Asn1.Sec.SecNamedCurves.GetByName("secp256r1").N;
        var s = n.Subtract(new Org.BouncyCastle.Math.BigInteger(1, signature, 32, 32)).ToByteArrayUnsigned();
        Array.Clear(signature, 32, 32);
        s.CopyTo(signature, 64 - s.Length);
        var other = $"{parts[0]}.{parts[1]}.{JoseJson.EncodeSegment(signature)}";
        Jws.Verify(other, IssuerPublic);
        Assert.Equal(HexSha(other), DcCredential.Parse(other + "~").Hash());
        Assert.NotEqual(Fixtures.GoHash, DcCredential.Parse(other + "~").Hash());
    }

    [Theory] // DC-003
    [InlineData("")]
    [InlineData("a.b.c")]
    [InlineData("not-a-jwt")]
    public void ParseRefusesMalformed(string compact)
    {
        var e = Assert.Throws<DigitalCredentialException>(() => DcCredential.Parse(compact));
        Assert.Equal(DigitalCredentialCode.Malformed, e.Code);
        IsJose(JoseError.Malformed, e);
    }

    [Fact] // DC-003, DC-004
    public void ParseLimitsAndStructureOnly()
    {
        var disclosures = string.Concat(Enumerable.Range(0, 1001).Select(i => $"d{i}~"));
        Assert.Throws<DigitalCredentialException>(() => DcCredential.Parse("a.b.c~" + disclosures));
        Assert.Throws<DigitalCredentialException>(() => DcCredential.Parse("a.b.c~" + new string('d', 1 << 20) + "~"));
        // Neither header, payload nor signature is read.
        Assert.Equal("x.y.z~junk~", DcCredential.Parse("x.y.z~junk~").Serialize());
    }

    [Fact] // DC-062, interop: a Go-issued, Go-presented credential with decoys and Key Binding
    public async Task VerifiesGoPresentation()
    {
        var checker = new Status(_ => 0);
        var result = await Verify(Fixtures.GoPresentation, Bound with { StatusChecker = checker });
        Assert.True(result.KeyBound);
        Assert.Equal(Iss, result.Issuer);
        Assert.Equal(Vct, result.Vct);
        Assert.Equal((byte?)0, result.Status);
        Assert.Equal(new StatusRef("https://status.example/lists/1", 7), Assert.Single(checker.Asked));
        Assert.Equal("Zoë", result.Claims["given_name"]);
        Assert.Equal("""{"country":"DE","locality":"X"}""", ToJson(result.Claims["address"]));
        Assert.Equal("""["DE"]""", ToJson(result.Claims["nationalities"]));
    }

    [Fact] // interop: .NET selects the same disclosures in the same order as Go
    public async Task PresentsLikeGo()
    {
        var presented = await DcCredential.Parse(Fixtures.GoCredential).PresentAsync(new PresentRequest
        {
            Reveal = Paths(P("given_name"), P("address", "country")),
        });
        var expected = Fixtures.GoPresentation[..(Fixtures.GoPresentation.LastIndexOf('~') + 1)];
        Assert.Equal(expected, presented.Serialize());
    }
}
