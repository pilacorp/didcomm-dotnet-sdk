using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using Pila.CredentialSdk.DidComm.Credential.Vp;
using Pila.CredentialSdk.DidComm.Tests.Credential.Common;
using Xunit;
using Go = Pila.CredentialSdk.DidComm.Tests.Credential.Vc.GoVcInterop;
using Parser = Pila.CredentialSdk.DidComm.Credential.Vp.Presentation;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Vp;

public class EmbeddedResolverTests
{
    // Go vp/presentation_helper.go:78 always forwards vc.WithResolver(options.resolver), built from the presentation's
    // base URL; a base URL given in the vc options only sets a field vc.getOptions ignores once a resolver exists.
    // Probe against Go v1.14.1 and main: ParsePresentation(vp, WithBaseURL(A), WithVCValidation(vc.WithBaseURL(B))) fetched
    // GET /AAA/did:example:p256 and never B.
    [Fact]
    public void EmbeddedCredentials_ResolveThroughThePresentationsBaseUrl_NotTheOneInVcOptions()
    {
        static string Doc(string path) => JsonSerializer.Serialize(Go.Resolver.ResolveDocument(path[1..]));
        using var a = new LoopbackRedirects(path => (200, null, Doc(path)));
        using var b = new LoopbackRedirects(path => (200, null, Doc(path)));

        var presentation = Parser.ParsePresentation(Go.Raw("vp_json_p256"));
        presentation.Verify(PresentationOpts.WithBaseUrl(a.Url), PresentationOpts.WithExpectedChallenge("n-1"),
            PresentationOpts.WithExpectedDomain("v.example"),
            PresentationOpts.WithVCValidation(CredentialOpts.WithBaseUrl(b.Url)));

        Assert.NotEmpty(a.Paths);
        Assert.Empty(b.Paths);
    }
}
