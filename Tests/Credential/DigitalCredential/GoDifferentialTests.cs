using System.Net;
using System.Text;
using Pila.CredentialSdk.DidComm.Credential.DigitalCredential;
using Xunit;
using static Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential.Shared;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential;

/// <summary>Cases where a differential run against go-credential-sdk v1.14.1 found .NET behaving otherwise; the expected values are Go's.</summary>
public class GoDifferentialTests
{
    private const string Issuer = "https://issuer.example/tenant";

    [Theory] // DC-357: Go mime.ParseMediaType
    [InlineData("application/json", true)]
    [InlineData("APPLICATION/JSON; charset=utf-8", true)]
    [InlineData("application/json;", true)]
    [InlineData("application/json ; x=\"y\\\"z\"", true)]
    [InlineData("application/json;a=b;a=b", true)]
    [InlineData("application/json; charset", false)]
    [InlineData("application/json;a=b;a=c", false)]
    [InlineData("application/json;;", false)]
    [InlineData("application/json; =v", false)]
    [InlineData("application/json;x=\"unterminated", false)]
    [InlineData("application/json;x=y z", false)]
    public async Task ContentType(string contentType, bool accepted)
    {
        var stub = new Stub(_ => Response($"{{\"issuer\":\"{Issuer}\",\"jwks\":{{\"keys\":[]}}}}", contentType));
        var resolver = new IssuerMetadataResolver(new IssuerMetadataResolverOptions { HttpClient = stub.Client });
        if (accepted) Assert.Empty(await resolver.GetKeysAsync(Issuer));
        else Assert.Equal(FetchError.ContentTypeNotAccepted, (await Assert.ThrowsAsync<FetchException>(() => resolver.GetKeysAsync(Issuer))).Kind);
    }

    [Theory] // DC-353
    [InlineData("", FetchError.Status)]
    [InlineData("https:x", FetchError.RedirectTargetNotAllowed)]
    [InlineData("https://issuer.example/%zz", FetchError.Failed)]
    public async Task BadLocation(string location, FetchError kind)
    {
        var stub = new Stub(_ => Response("", null, HttpStatusCode.Found, ("Location", location)));
        var resolver = new IssuerMetadataResolver(new IssuerMetadataResolverOptions { HttpClient = stub.Client });
        Assert.Equal(kind, (await Assert.ThrowsAsync<FetchException>(() => resolver.GetKeysAsync(Issuer))).Kind);
        Assert.Single(stub.Requests);
    }

    [Theory] // DC-171, DC-353: the request line Go sends
    [InlineData("/a%41%7e%2F?x=%41", null, "/a%41%7e%2F?x=%41")]
    [InlineData("/a/./b/../%2e%2E", null, "/a/./b/../%2e%2E")]
    [InlineData("/r/s", "/a%41%2f", "/a%41%2f")]
    [InlineData("/r/s", "b%7e/./c", "/r/b%7e/c")]
    [InlineData("/r/s", "../up", "/up")]
    [InlineData("/r/s?old", "?only=%41", "/r/s?only=%41")]
    [InlineData("/r/s", "//types.example/%2e%2e/z", "/%2e%2e/z")]
    [InlineData("/r/s", "/a/b/..", "/a/")]
    public async Task PathSentAsWritten(string path, string? location, string sent)
    {
        var first = true;
        var stub = new Stub(_ =>
        {
            var redirect = first && location != null;
            first = false;
            return redirect ? Redirect(location!) : Response("{}");
        });
        var resolver = new HttpTypeMetadataResolver(new HttpTypeMetadataResolverOptions { HttpClient = stub.Client });
        await resolver.GetMetadataAsync(new TypeMetadataRef("https://types.example" + path));
        Assert.Equal(sent, stub.Requests[^1].RequestUri!.PathAndQuery);
    }

    [Fact] // DC-318..320: a set but empty object is written as {} (a Go pointer to a struct)
    public void EncodeKeepsEmptyObjects()
    {
        static TypeMetadataDocument With(TypeRendering rendering) => new() { Vct = "urn:a", Display = [new TypeDisplay { Locale = "en", Name = "n", Rendering = rendering }] };
        string Json(TypeRendering r) => Encoding.UTF8.GetString(With(r).Encode().Bytes);
        const string head = "{\"vct\":\"urn:a\",\"display\":[{\"locale\":\"en\",\"name\":\"n\",\"rendering\":";
        Assert.Equal(head + "{}}]}", Json(new TypeRendering()));
        Assert.Equal(head + "{\"simple\":{}}}]}", Json(new TypeRendering { Simple = new SimpleRendering() }));
        Assert.Throws<TypeMetadataException>(() => Json(new TypeRendering { Simple = new SimpleRendering { Logo = new TypeImage() } }));
        Assert.Throws<TypeMetadataException>(() => Json(new TypeRendering { Simple = new SimpleRendering { BackgroundImage = new TypeImage() } }));
    }

    [Theory] // DC-201..203: Go url.Parse leaves these in a host
    [InlineData("https://exa<mple.com")]
    [InlineData("https://exa\"mple.com")]
    [InlineData("https://*.exampl].com")]
    public void OriginHostCharactersGoAccepts(string origin) =>
        _ = new IssuerMetadataResolver(new IssuerMetadataResolverOptions { TrustedIssuerOrigins = [origin] });
}
