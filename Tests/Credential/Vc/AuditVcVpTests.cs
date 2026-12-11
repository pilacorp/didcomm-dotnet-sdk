using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Dto;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using Pila.CredentialSdk.DidComm.Credential.Vp;
using Xunit;
using Go = Pila.CredentialSdk.DidComm.Tests.Credential.Vc.GoVcInterop;
using static Pila.CredentialSdk.DidComm.Tests.Credential.Vc.VcFixture;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Vc;

/// <summary>Cases where a differential run against Go v1.14.1 showed .NET deciding differently.</summary>
public class AuditVcVpTests
{
    // VC-024: encoding/json refuses a number outside float64, so Go reads this as no JSON object at all.
    [Fact]
    public void ANumberOutsideFloat64IsRefused()
    {
        var json = """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":"VerifiableCredential","issuer":"did:a:1","credentialSubject":{"n":1e400}}""";
        Rejects(() => global::Pila.CredentialSdk.DidComm.Credential.Vc.Credential.ParseCredential(Encoding.UTF8.GetBytes(json)), "failed to parse credential");
    }

    // VC-084 / VC-088: Go converts the claim to int64; past its range the token is refused.
    [Theory]
    [InlineData("exp")]
    [InlineData("nbf")]
    public void ATimeClaimOutsideInt64IsRefused(string claim)
    {
        var document = Document();
        document[claim] = 1e300;
        var token = Token("vc+jwt", document);
        Rejects(() => JoseCredential.ParseJoseCredential(token, VcFixture.WithResolver, CredentialOpts.WithVerifyProof()),
            $"invalid {claim} value");
    }

    // VC-114: Go refuses any non-null proof member, an empty array included.
    [Fact]
    public void AnEcdsaSdBaseProofRefusesAnEmptyProofArray()
    {
        var document = Document();
        document["proof"] = Array.Empty<object>();
        var credential = EcdsaSdCredential.ParseEcdsaSdCredential(JsonSerializer.SerializeToUtf8Bytes(document));
        Rejects(() => credential.AddProofByProvider(P256, null, VcFixture.WithResolver), "already carries a proof");
    }

    // VP-005: the vp+jwt parser strips quotes, then whitespace; quotes inside the whitespace stay and fail to decode.
    [Fact]
    public void TheVpJwtParserDoesNotStripQuotesTwice()
    {
        var token = Token("vp+jwt", new Dictionary<string, object>
        {
            ["@context"] = new[] { V2 }, ["type"] = "VerifiablePresentation", ["holder"] = Go.P256Did,
        });
        JosePresentation.ParseJosePresentation($"\"{token}\"");
        Rejects(() => JosePresentation.ParseJosePresentation($" \"{token}\" "), "failed to decode header");
    }

    // VP-126: every proof naming the selected method must carry the expected values, not only the verified one.
    [Fact]
    public void TheExpectedChallengeIsCheckedOnEveryProofOfTheSelectedMethod()
    {
        var presentation = JsonPresentation.NewJsonPresentation(new PresentationContents
        {
            Context = [V2, Examples], Types = ["VerifiablePresentation"], Holder = Go.P256Did,
        });
        var resolver = PresentationOpts.WithResolver(VcFixture.Resolver);
        presentation.AddProofByProvider(P256, resolver, PresentationOpts.WithChallenge("n1"));
        presentation.AddProofByProvider(P256, resolver);

        Rejects(() => presentation.Verify(resolver, PresentationOpts.WithExpectedChallenge("n1"),
            PresentationOpts.WithProofVerificationMethod(Go.P256Did + "#key-1")), "challenge");
    }
}
