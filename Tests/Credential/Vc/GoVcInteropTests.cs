using System.Security.Cryptography;
using System.Text;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using Xunit;
using Go = Pila.CredentialSdk.DidComm.Tests.Credential.Vc.GoVcInterop;
using Parser = Pila.CredentialSdk.DidComm.Credential.Vc.Credential;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Vc;

/// <summary>Credentials issued by go-credential-sdk v1.14.1 verify here, with the same bytes and hashes.</summary>
public class GoVcInteropTests
{
    private static readonly CredentialOpt[] Opts =
    [
        CredentialOpts.WithResolver(Go.Resolver), CredentialOpts.WithCheckExpiration(),
    ];

    [Theory]
    [InlineData("json_p256", "JSON")]
    [InlineData("json_k1", "JSON")]
    [InlineData("jwt_p256", "JWT")]
    [InlineData("jwt_k1", "JWT")]
    [InlineData("jose_p256", "JOSE")]
    [InlineData("jose_k1", "JOSE")]
    [InlineData("sdjwt_p256", "JOSE")]
    [InlineData("sdjwt_k1", "JOSE")]
    [InlineData("sdjwt_present_p256", "JOSE")]
    [InlineData("sdjwt_present_k1", "JOSE")]
    [InlineData("sd_base", "JSON")]
    [InlineData("sd_derived", "JSON")]
    [InlineData("numbers_json_p256", "JSON")]
    [InlineData("numbers_json_k1", "JSON")]
    [InlineData("numbers_sdjwt_p256", "JOSE")]
    [InlineData("numbers_sdjwt_k1", "JOSE")]
    public void GoCredential_ParsesVerifiesAndHashesTheSame(string name, string type)
    {
        var credential = Parser.ParseCredential(Go.Raw(name));
        Assert.Equal(type, credential.GetType());
        credential.Verify(Opts);
        Assert.Equal(Go.Contents(name), Encoding.UTF8.GetString(credential.GetContents()));
        Assert.Equal(Go.Hash(name), credential.Hash());
        if (type != "JSON") Assert.Equal(Go.Text(name), credential.Serialize());
    }

    [Fact]
    public void GoSdBaseProof_DerivesHere()
    {
        var derived = EcdsaSdCredential.ParseEcdsaSdCredential(Go.Raw("sd_base"))
            .Derive(["credentialSubject.age", "/credentialSubject/emails/1"]);
        derived.Verify(Opts);
        Assert.Equal(30, Convert.ToInt32(derived.ExtractField("credentialSubject.age")));
        Assert.Null(derived.ExtractField("credentialSubject.name"));
    }

    // Constructors write the document and the signing input Go writes, byte for byte.
    [Theory]
    [InlineData("p256")]
    [InlineData("k1")]
    public void Constructors_WriteTheBytesGoWrites(string curve)
    {
        var opts = CredentialOpts.WithResolver(Go.Resolver);
        var did = Go.Did(curve);

        var json = JsonCredential.NewJsonCredential(Go.NewContents(Go.P256Did));
        Assert.Equal(Go.Contents("unsigned"), Encoding.UTF8.GetString(json.GetContents()));

        var jwt = JwtCredential.NewJwtCredential(Go.NewContents(did), opts);
        var goJwt = Go.Text("jwt_" + curve);
        Assert.Equal(goJwt[..goJwt.LastIndexOf('.')], Encoding.UTF8.GetString(jwt.GetSigningInput()));

        var jose = JoseCredential.NewJoseCredential(Go.NewContents(did), opts);
        // iat is the build time: everything else matches.
        static string WithoutIat(string token) => System.Text.RegularExpressions.Regex.Replace(
            Encoding.UTF8.GetString(Pila.CredentialSdk.DidComm.Credential.Common.Util.Util.Base64UrlDecode(
                token.Split('.')[1])), "\"iat\":\\d+,", "");
        Assert.Equal(WithoutIat(Go.Text("jose_" + curve)), WithoutIat((string)jose.Serialize()));
        Assert.Equal(Go.Text("jose_" + curve).Split('.')[0], ((string)jose.Serialize()).Split('.')[0]);
    }

    // go-ethereum signs with RFC 6979 nonces, and so does DefaultProvider: the token is identical.
    [Fact]
    public void Secp256k1Jwt_IsTheTokenGoIssues()
    {
        var jwt = JwtCredential.NewJwtCredential(Go.NewContents(Go.K1Did), CredentialOpts.WithResolver(Go.Resolver));
        jwt.AddProofByProvider(Go.Signer("k1"));
        Assert.Equal(Go.Text("jwt_k1"), jwt.Serialize());
        Assert.Equal(Go.Hash("jwt_k1"), jwt.Hash());
    }

    [Fact]
    public void Vc020_ContentsAndSigningInputMatch()
    {
        var json = JsonCredential.NewJsonCredential(new CredentialContents
        {
            Context = ["https://www.w3.org/ns/credentials/v2"],
            Id = "urn:uuid:3978344f-8596-4c3a-a978-8fcaba3903c5",
            Types = ["VerifiableCredential"],
            Issuer = "did:example:issuer",
            ValidFrom = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc),
            Subject = [new Subject { Id = "did:example:subject" }],
        });
        Assert.Equal("bc3fdc25b66ae2ad030d8e974dda41788d8b1dcb1b661881ccd790df5d481720",
            Convert.ToHexString(SHA256.HashData(json.GetContents())).ToLowerInvariant());
        Assert.Equal(Go.Item("vc020").GetProperty("value").GetString(),
            Convert.ToHexString(json.GetSigningInput()).ToLowerInvariant());
    }
}
