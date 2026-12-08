using System.Text;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using Pila.CredentialSdk.DidComm.Credential.Vp;
using Xunit;
using Go = Pila.CredentialSdk.DidComm.Tests.Credential.Vc.GoVcInterop;
using Parser = Pila.CredentialSdk.DidComm.Credential.Vp.Presentation;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Vp;

/// <summary>
/// Presentations issued by go-credential-sdk v1.14.1, each carrying Go credentials, verify here with the embedded
/// credentials checked and the same document bytes.
/// </summary>
public class GoVpInteropTests
{
    private static readonly PresentationOpt[] Opts =
    [
        PresentationOpts.WithResolver(Go.Resolver),
        PresentationOpts.WithVCValidation(CredentialOpts.WithCheckExpiration()),
        PresentationOpts.WithExpectedChallenge("n-1"),
        PresentationOpts.WithExpectedDomain("v.example"),
        PresentationOpts.WithCheckExpiration(),
    ];

    [Theory]
    [InlineData("vp_json_p256", "JSON")]
    [InlineData("vp_json_k1", "JSON")]
    [InlineData("vp_jwt_p256", "JWT")]
    [InlineData("vp_jwt_k1", "JWT")]
    [InlineData("vp_jose_p256", "JOSE")]
    [InlineData("vp_jose_k1", "JOSE")]
    public void GoPresentation_ParsesAndVerifies(string name, string type)
    {
        var presentation = Parser.ParsePresentation(Go.Raw(name));
        Assert.Equal(type, presentation.GetType());
        presentation.Verify(Opts);
        Assert.Equal(Go.Contents(name), Encoding.UTF8.GetString(presentation.GetContents()));
        if (type != "JSON") Assert.Equal(Go.Text(name), presentation.Serialize());
        if (presentation is JosePresentation jose) Assert.Equal(Go.Hash(name), jose.Hash());
    }

    [Theory] // numbers at the edges of float64 formatting survive embedding
    [InlineData("numbers_vp_p256")]
    [InlineData("numbers_vp_k1")]
    public void GoPresentation_WithAwkwardNumbers_Verifies(string name)
    {
        var presentation = Parser.ParsePresentation(Go.Raw(name));
        presentation.Verify(PresentationOpts.WithResolver(Go.Resolver), PresentationOpts.WithVCValidation());
        Assert.Equal(Go.Contents(name), Encoding.UTF8.GetString(presentation.GetContents()));
    }

    private static PresentationContents Contents(string holder, params string[] embedded) => new()
    {
        Context = ["https://www.w3.org/ns/credentials/v2"],
        Id = "urn:uuid:vp-1",
        Types = ["VerifiablePresentation"],
        Holder = holder,
        VerifiableCredentials = embedded
            .Select(name => Pila.CredentialSdk.DidComm.Credential.Vc.Credential.ParseCredential(Go.Raw(name)))
            .ToList(),
    };

    // RFC 6979 secp256k1: from the same credentials, the same VC 1.1 JWT presentation Go issues, byte for byte.
    [Fact]
    public void Secp256k1JwtPresentation_IsTheTokenGoIssues()
    {
        var vp = JwtPresentation.NewJwtPresentation(
            Contents(Go.K1Did, "json_p256", "json_k1", "jwt_p256", "jose_k1", "sdjwt_present_p256", "sd_derived"),
            PresentationOpts.WithResolver(Go.Resolver), PresentationOpts.WithChallenge("n-1"),
            PresentationOpts.WithDomain("v.example"));
        vp.AddProofByProvider(Go.Signer("k1"));
        Assert.Equal(Go.Text("vp_jwt_k1"), vp.Serialize());
    }

    // vp+jwt differs only in iat.
    [Fact]
    public void VpJwtPayload_IsTheOneGoWrites()
    {
        var vp = JosePresentation.NewJosePresentation(
            Contents(Go.P256Did, "jose_p256", "sdjwt_p256", "sdjwt_present_k1"),
            PresentationOpts.WithResolver(Go.Resolver), PresentationOpts.WithChallenge("n-1"),
            PresentationOpts.WithDomain("v.example"));
        static string WithoutIat(byte[] json) =>
            System.Text.RegularExpressions.Regex.Replace(Encoding.UTF8.GetString(json), "\"iat\":\\d+,", "");
        Assert.Equal(WithoutIat(Encoding.UTF8.GetBytes(Go.Contents("vp_jose_p256"))), WithoutIat(vp.GetContents()));
        Assert.Equal(Go.Text("vp_jose_p256").Split('.')[0], ((string)vp.Serialize()).Split('.')[0]);
    }
}
