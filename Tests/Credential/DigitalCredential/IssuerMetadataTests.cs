using System.Net;
using System.Text;
using Pila.CredentialSdk.DidComm.Credential.DigitalCredential;
using Pila.CredentialSdk.DidComm.Credential.Jose;
using Xunit;
using static Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential.Shared;
using Code = Pila.CredentialSdk.DidComm.Credential.DigitalCredential.DigitalCredentialCode;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential;

public class IssuerMetadataTests
{
    private static string Key(string kid, string extra = "") => ToJson(Jwk.FromPublicKey(IssuerPublic))[..^1] + $",\"kid\":\"{kid}\"{extra}}}";

    private static string Metadata(string keys, string issuer = Iss) => $"{{\"issuer\":\"{issuer}\",\"jwks\":{{\"keys\":[{keys}]}}}}";

    private static IssuerMetadataResolver Resolver(Stub stub, IssuerMetadataResolverOptions? options = null) =>
        new((options ?? new IssuerMetadataResolverOptions()) with { HttpClient = stub.Client });

    private static Stub Serving(string body, params (string, string)[] headers) => new(_ => Response(body, "application/json", HttpStatusCode.OK, headers));

    // ---- selection and chaining -------------------------------------------------

    [Fact] // DC-161..163
    public void Select()
    {
        var two = new[] { new IssuerPublicKey("a", IssuerPublic), new IssuerPublicKey("b", HolderPublic) };
        static JwsHeader H(object? kid) => new(new Dictionary<string, object?> { ["kid"] = kid });
        Assert.Same(HolderPublic, IssuerKeys.Select(two, H("b")));
        Assert.Same(IssuerPublic, IssuerKeys.Select([two[0]], new JwsHeader()));
        foreach (var (keys, header) in new (IssuerPublicKey[], JwsHeader)[]
        {
            (two, H("c")), (two, new JwsHeader()), ([], new JwsHeader()), (two, H(1)), (two, H("")),
            ([two[0], two[0]], H("a")), ([new IssuerPublicKey("a", null)], H("a")),
        })
        {
            Assert.Throws<InvalidOperationException>(() => IssuerKeys.Select(keys, header));
        }
    }

    // go main TestSelectNoKidManyKeysNamesTheFix: only the issuer can fix a token with no kid, so the text says so.
    [Fact]
    public void SelectNoKidManyKeysNamesTheFix()
    {
        var two = new[] { new IssuerPublicKey("a", IssuerPublic), new IssuerPublicKey("b", HolderPublic) };
        var e = Assert.Throws<InvalidOperationException>(() => IssuerKeys.Select(two, new JwsHeader()));
        Assert.Contains("the issuer must set kid", e.Message);
    }

    private sealed class Answer(Func<IReadOnlyList<IssuerPublicKey>> answer) : IIssuerKeyResolver
    {
        public int Calls;

        public Task<IReadOnlyList<IssuerPublicKey>> GetKeysAsync(string iss, CancellationToken cancellationToken = default)
        {
            Calls++;
            return Task.FromResult(answer());
        }
    }

    [Fact] // DC-165..169
    public async Task Chain()
    {
        IReadOnlyList<IssuerPublicKey> keys = [new IssuerPublicKey("a", IssuerPublic)];
        var notMine = new Answer(() => throw new IssuerNotSupportedException("x"));
        var mine = new Answer(() => keys);
        var never = new Answer(() => keys);
        Assert.Same(keys, await IssuerKeys.Chain(notMine, mine, never).GetKeysAsync(Iss));
        Assert.Equal(0, never.Calls);
        var down = new Answer(() => throw new IOException("down"));
        await Assert.ThrowsAsync<IOException>(() => IssuerKeys.Chain(down, never).GetKeysAsync(Iss));
        Assert.Equal(0, never.Calls);
        await Assert.ThrowsAsync<IssuerNotSupportedException>(() => IssuerKeys.Chain(notMine, notMine).GetKeysAsync(Iss));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => IssuerKeys.Chain(never).GetKeysAsync(Iss, new CancellationToken(true)));
        Assert.Equal(0, never.Calls);
        // go main TestMultiKeepsEachReason; one that gave no reason adds none.
        var refused = await Assert.ThrowsAsync<IssuerNotSupportedException>(() => IssuerKeys.Chain(
            new Answer(() => throw new IssuerNotSupportedException("first reason")), new Answer(() => throw new IssuerNotSupportedException("")),
            new Answer(() => throw new IssuerNotSupportedException("second reason"))).GetKeysAsync(Iss));
        Assert.Equal("issuerkey: issuer not supported: no resolver accepts this issuer: first reason; second reason", refused.Message);
        Assert.Equal("issuerkey: issuer not supported: no resolver accepts this issuer",
            (await Assert.ThrowsAsync<IssuerNotSupportedException>(() => IssuerKeys.Chain(
                new Answer(() => throw new IssuerNotSupportedException(""))).GetKeysAsync(Iss))).Message);
        Assert.Throws<JoseException>(() => IssuerKeys.Chain());
        Assert.Throws<JoseException>(() => IssuerKeys.Chain(mine, null!));
    }

    // ---- well-known URL ---------------------------------------------------------

    [Theory] // DC-170, DC-171
    [InlineData("https://example.com", "https://example.com/.well-known/jwt-vc-issuer")]
    [InlineData("https://example.com/", "https://example.com/.well-known/jwt-vc-issuer")]
    [InlineData("https://example.com/tenant/1234", "https://example.com/.well-known/jwt-vc-issuer/tenant/1234")]
    [InlineData("https://example.com:8443/t///", "https://example.com:8443/.well-known/jwt-vc-issuer/t")]
    [InlineData("https://example.com/a..b/.c/...", "https://example.com/.well-known/jwt-vc-issuer/a..b/.c/...")]
    [InlineData("https://example.com/a%2Fb;c/%25/:x/%252e", "https://example.com/.well-known/jwt-vc-issuer/a%2Fb;c/%25/:x/%252e")]
    public void MetadataUrl(string iss, string want) => Assert.Equal(want, IssuerMetadataResolver.MetadataUrl(iss));

    [Theory] // DC-172..175
    [InlineData("https://example.com/a/../b")]
    [InlineData("https://example.com/.")]
    [InlineData("https://example.com/%2e%2E/b")]
    [InlineData("https://example.com/a%2F..%2Fb")]
    [InlineData("https://example.com/a%5C..")]
    [InlineData("https://example.com/..;x/b")]
    [InlineData("")]
    [InlineData("https://user@example.com")]
    [InlineData("https://@example.com")]
    [InlineData("https://example.com?x")]
    [InlineData("https://example.com/#f")]
    [InlineData("https://é.example")]
    [InlineData("https:///x")]
    [InlineData("http://example.com")]
    [InlineData("urn:example:issuer")]
    [InlineData("did:example:123")]
    public async Task NotSupported(string iss)
    {
        var stub = Serving("{}");
        await Assert.ThrowsAsync<IssuerNotSupportedException>(() => Resolver(stub).GetKeysAsync(iss));
        Assert.Empty(stub.Requests);
    }

    // ---- documents --------------------------------------------------------------

    [Fact] // DC-176, DC-061
    public async Task InlineKeys()
    {
        var stub = Serving(Metadata(Key("k1") + "," + Key("k2")));
        var keys = await Resolver(stub).GetKeysAsync(Iss);
        Assert.Equal(["k1", "k2"], keys.Select(k => k.Kid));
        var request = Assert.Single(stub.Requests);
        Assert.Equal(Iss + "/.well-known/jwt-vc-issuer", request.RequestUri!.AbsoluteUri);
        Assert.Equal("application/json", string.Join(",", request.Headers.NonValidated["Accept"]));
        Assert.Equal("identity", string.Join(",", request.Headers.NonValidated["Accept-Encoding"]));
        var r = await Verify(Token(Plain()), new VerifyOptions { Now = Now }, Resolver(stub));
        Assert.Equal(Iss, r.Issuer);
    }

    private static Stub Split(string jwksContentType, string metadataAge, string setAge) => new(r => r.RequestUri!.AbsolutePath == "/jwks"
        ? Response($"{{\"keys\":[{Key("k1")}]}}", jwksContentType, HttpStatusCode.OK, ("Cache-Control", "max-age=" + setAge))
        : Response($"{{\"issuer\":\"{Iss}\",\"jwks_uri\":\"{Iss}/jwks\"}}", "application/json", HttpStatusCode.OK, ("Cache-Control", "max-age=" + metadataAge)));

    [Theory] // DC-177
    [InlineData("application/jwk-set+json")]
    [InlineData("Application/JSON; charset=utf-8")]
    public async Task JwksUri(string contentType)
    {
        var stub = Split(contentType, "1", "1");
        Assert.Equal("k1", Assert.Single(await Resolver(stub).GetKeysAsync(Iss)).Kid);
        Assert.Equal("application/jwk-set+json, application/json", string.Join(",", stub.Requests[1].Headers.NonValidated["Accept"]));
    }

    private static async Task<int> RequestsAfter(Stub stub, IssuerMetadataResolverOptions? options, params int[] seconds)
    {
        var resolver = Resolver(stub, options);
        var now = Now;
        resolver.Now = () => now;
        foreach (var s in seconds)
        {
            now = Now.AddSeconds(s);
            await resolver.GetKeysAsync(Iss);
        }
        return stub.Requests.Count;
    }

    [Fact] // DC-178..181
    public async Task CacheLifetime()
    {
        (string, string) age = ("Cache-Control", "max-age=3600");
        Assert.Equal(1, await RequestsAfter(Serving(Metadata(Key("k1")), age), null, 0, 3599));
        Assert.Equal(2, await RequestsAfter(Serving(Metadata(Key("k1")), age), null, 0, 3600));
        Assert.Equal(2, await RequestsAfter(Serving(Metadata(Key("k1")), age), new IssuerMetadataResolverOptions { DisableCache = true }, 0, 0));
        Assert.Equal(4, await RequestsAfter(Split("application/json", "100", "10"), null, 0, 10));
        Assert.Equal(4, await RequestsAfter(Split("application/json", "10", "100"), null, 0, 10));
        var year = ("Cache-Control", "max-age=31536000");
        Assert.Equal(1, await RequestsAfter(Serving(Metadata(Key("k1")), year), null, 0, 86399));
        Assert.Equal(2, await RequestsAfter(Serving(Metadata(Key("k1")), year), null, 0, 86400));
    }

    [Fact] // DC-182
    public async Task CacheBudget()
    {
        var stub = new Stub(r => Response(Metadata(Key("k1"), "https://" + r.RequestUri!.Host), "application/json", HttpStatusCode.OK,
            ("Cache-Control", r.RequestUri.Host == "a.example" ? "max-age=10" : "max-age=100")));
        // Room for one entry (222 + iss + 250 + kid).
        var resolver = new IssuerMetadataResolver(new IssuerMetadataResolverOptions { HttpClient = stub.Client }, 600);
        var now = Now;
        resolver.Now = () => now;
        await resolver.GetKeysAsync("https://a.example");
        await resolver.GetKeysAsync("https://b.example"); // full, a is live: b is not stored
        await resolver.GetKeysAsync("https://a.example");
        await resolver.GetKeysAsync("https://b.example");
        Assert.Equal(3, stub.Requests.Count);
        now = Now.AddSeconds(10); // a expired: dropped, b stored
        await resolver.GetKeysAsync("https://b.example");
        await resolver.GetKeysAsync("https://b.example");
        Assert.Equal(4, stub.Requests.Count);
    }

    [Theory] // DC-183..186
    [InlineData("""{"issuer":"https://issuer.example/","jwks":{"keys":[]}}""")]
    [InlineData("[]")]
    [InlineData("""{"jwks":{"keys":[]}}""")]
    [InlineData("""{"issuer":1,"jwks":{"keys":[]}}""")]
    [InlineData("""{"issuer":"https://issuer.example"}""")]
    [InlineData("""{"issuer":"https://issuer.example","jwks":{"keys":[]},"jwks_uri":null}""")]
    [InlineData("""{"issuer":"https://issuer.example","jwks":null}""")]
    [InlineData("""{"issuer":"https://issuer.example","jwks":[]}""")]
    [InlineData("""{"issuer":"https://issuer.example","jwks_uri":"http://issuer.example/jwks"}""")]
    [InlineData("""{"issuer":"https://issuer.example","jwks_uri":"not a uri"}""")]
    [InlineData("""{"issuer":"https://issuer.example","jwks_uri":1}""")]
    [InlineData("""{"issuer":"https://issuer.example","jwks":{}}""")]
    [InlineData("""{"issuer":"https://issuer.example","jwks":{"keys":{}}}""")]
    [InlineData("""{"issuer":"https://issuer.example","jwks":{"keys":[1]}}""")]
    public async Task NoUsableKey(string body)
    {
        var stub = Serving(body, ("Cache-Control", "max-age=60"));
        var resolver = Resolver(stub);
        await Assert.ThrowsAsync<NoUsableKeyException>(() => resolver.GetKeysAsync(Iss));
        await Assert.ThrowsAsync<NoUsableKeyException>(() => resolver.GetKeysAsync(Iss));
        Assert.Equal(2, stub.Requests.Count); // not cached, and no JWK Set request
    }

    [Fact] // DC-187..190
    public async Task KeyWalk()
    {
        var k1 = ToJson(Jwk.FromPublicKey(EcKeys.PublicKeyOf(EcKeys.PrivateKey(EcKeys.Secp256k1, [5]))));
        var usable = Metadata(string.Join(",",
            """{"kty":"RSA","n":"AQAB","e":"AQAB"}""",
            Key("enc", ""","use":"enc" """), Key("ops", ""","key_ops":["deriveKey"]"""), Key("alg", ""","alg":"ES256K" """),
            ToJson(Jwk.FromPublicKey(IssuerPublic))[..^1] + ""","kid":7}""",
            Key("ok", ""","use":"sig","alg":"ES256","key_ops":["sign","verify"]"""), ToJson(Jwk.FromPublicKey(IssuerPublic)), k1));
        var keys = await Resolver(Serving(usable)).GetKeysAsync(Iss);
        Assert.Equal(["ok", "", ""], keys.Select(k => k.Kid));
        Assert.Empty(await Resolver(Serving(Metadata(Key("enc", ""","use":"enc" """)))).GetKeysAsync(Iss));
    }

    // ---- retrieval --------------------------------------------------------------

    private static async Task<FetchException> Fails(FetchError kind, Stub stub, IssuerMetadataResolverOptions? options = null)
    {
        var e = await Assert.ThrowsAsync<FetchException>(() => Resolver(stub, options).GetKeysAsync(Iss));
        Assert.True(kind == e.Kind, e.Message);
        return e;
    }

    [Fact] // DC-191, DC-192, DC-358, DC-357
    public async Task RetrievalErrors()
    {
        await Fails(FetchError.BodyTooLarge, Serving(Metadata(Key("k1")) + new string(' ', 64 << 10)));
        var e = await Fails(FetchError.Status, new Stub(_ => Response("", null, HttpStatusCode.ServiceUnavailable)));
        Assert.Equal(503, e.StatusCode);
        foreach (var type in new[] { null, "text/html", "application/jwk-set+json", "junk" })
            await Fails(FetchError.ContentTypeNotAccepted, new Stub(_ => Response(Metadata(Key("k1")), type)));
    }

    [Fact] // DC-193, DC-348
    public async Task DefaultClientRefusesLoopback()
    {
        foreach (var host in new[] { "127.0.0.1:1", "localhost:1", "[::1]:1", "0.0.0.0", "[::]", "10.0.0.1", "[::ffff:169.254.169.254]" })
        {
            var resolver = new IssuerMetadataResolver();
            var e = await Assert.ThrowsAsync<FetchException>(() => resolver.GetKeysAsync("https://" + host));
            Assert.True(e.Kind == FetchError.AddressBlocked, host + ": " + e.Message);
        }
    }

    [Fact] // DC-084, DC-194, DC-353
    public async Task RedirectToHttp()
    {
        var stub = new Stub(_ => Redirect("http://issuer.example/x"));
        await Fails(FetchError.RedirectTargetNotAllowed, stub);
        Assert.Single(stub.Requests);
        var e = await Rejects(Code.IssuerKeyUnavailable, Token(Plain()), new VerifyOptions { Now = Now }, Resolver(stub));
        Assert.Equal(FetchError.RedirectTargetNotAllowed, Assert.IsType<FetchException>(e.InnerException).Kind);
        foreach (var location in new[] { "https:///x", "https://u@issuer.example/", "https://@issuer.example/", "//@issuer.example/", "ftp://issuer.example/" })
            await Fails(FetchError.RedirectTargetNotAllowed, new Stub(_ => Redirect(location)), new() { Redirects = RedirectPolicy.Any });
    }

    private static Stub RedirectingTo(string location) => new(r => r.RequestUri!.AbsolutePath.StartsWith("/.well-known")
        && r.RequestUri.Host == "issuer.example" && r.RequestUri.Port == 443 && r.RequestUri.Query == ""
        ? Redirect(location) : Response(Metadata(Key("k1"))));

    [Fact] // DC-195..197
    public async Task RedirectPolicies()
    {
        var trusted = new IssuerMetadataResolverOptions { TrustedIssuerOrigins = [Iss, "https://other.example"] };
        foreach (var target in new[] { "https://other.example/m", "https://issuer.example:8443/m" })
        {
            var stub = RedirectingTo(target);
            await Fails(FetchError.RedirectNotAllowed, stub, trusted);
            Assert.Single(stub.Requests);
        }
        foreach (var target in new[] { "https://ISSUER.example:443/m", "/m", "https://issuer.example/.well-known/x?1" })
            Assert.Single(await Resolver(RedirectingTo(target)).GetKeysAsync(Iss));
        var listed = new IssuerMetadataResolverOptions { Redirects = RedirectPolicy.To("https://other.example") };
        Assert.Single(await Resolver(RedirectingTo("https://other.example/m"), listed).GetKeysAsync(Iss));
        await Fails(FetchError.RedirectNotAllowed, RedirectingTo("https://third.example/m"), listed);
        Assert.Single(await Resolver(RedirectingTo("https://third.example/m"), new() { Redirects = RedirectPolicy.Any }).GetKeysAsync(Iss));

        // A jwks_uri redirect is judged the same way.
        var jwks = new Stub(r => r.RequestUri!.AbsolutePath == "/jwks" ? Redirect("https://other.example/jwks")
            : Response($"{{\"issuer\":\"{Iss}\",\"jwks_uri\":\"{Iss}/jwks\"}}"));
        await Fails(FetchError.RedirectNotAllowed, jwks, trusted);
        Assert.Equal(2, jwks.Requests.Count);
    }

    [Fact] // DC-353, DC-354, DC-364
    public async Task EveryHop()
    {
        var hops = 0;
        var loop = new Stub(_ => Redirect("/" + ++hops));
        await Fails(FetchError.TooManyRedirects, loop);
        Assert.Equal(4, loop.Requests.Count);

        // The second hop is judged against the first URL, not the one before it.
        var chain = new Stub(r => r.RequestUri!.Host == "issuer.example"
            ? Redirect("https://other.example/a") : Redirect("https://other.example/b"));
        await Fails(FetchError.RedirectNotAllowed, chain, new() { Redirects = RedirectPolicy.SameOrigin });
        Assert.Single(chain.Requests);

        // A redirect's own freshness lowers the result.
        Stub Fresh(params (string, string)[] onRedirect) => new(r => r.RequestUri!.AbsolutePath == "/m"
            ? Response(Metadata(Key("k1")), "application/json", HttpStatusCode.OK, ("Cache-Control", "max-age=100"))
            : Redirect("/m", onRedirect));
        Assert.Equal(2, await RequestsAfter(Fresh(("Cache-Control", "max-age=100")), null, 0, 99));
        Assert.Equal(4, await RequestsAfter(Fresh(("Cache-Control", "max-age=10")), null, 0, 10));
        Assert.Equal(4, await RequestsAfter(Fresh(), null, 0, 0));
    }

    [Fact] // DC-354: the policy sees the first URL on every hop
    public async Task SecondHopJudgedAgainstFirstUrl()
    {
        var starts = new List<string>();
        var limits = new FetchLimits(100) { Follow = (start, target) => { starts.Add(start.Host); return start.Host == target.Host || target.Host == "b.example"; } };
        var stub = new Stub(r => r.RequestUri!.Host == "a.example" ? Redirect("https://b.example/1") : Redirect("https://b.example/2"));
        var e = await Assert.ThrowsAsync<FetchException>(() => SafeHttp.GetAsync(stub.Client, "https://a.example/", ["application/json"], limits, default));
        // Hops 2 to 4 stay on b.example, which the rule allows by name; the count then ends it.
        Assert.Equal(FetchError.TooManyRedirects, e.Kind);
        Assert.Equal(["a.example", "a.example", "a.example", "a.example"], starts);

        // Allowed by the list for the first hop, then a same-origin hop of that other host: still within the list.
        var listed = new IssuerMetadataResolverOptions { Redirects = RedirectPolicy.To("https://b.example") };
        var chain = new Stub(r => r.RequestUri!.Host == "issuer.example" ? Redirect("https://b.example/1") : Redirect("https://c.example/2"));
        await Fails(FetchError.RedirectNotAllowed, chain, listed);
        Assert.Equal(2, chain.Requests.Count);
    }

    [Theory] // DC-171: what is asked for on the wire
    [InlineData("https://example.com/a..b/.c/...")]
    [InlineData("https://example.com/a%2Fb;c/%25/:x/%252e")]
    public async Task PathSentAsWritten(string iss)
    {
        var stub = Serving("{}");
        await Assert.ThrowsAsync<NoUsableKeyException>(() => Resolver(stub).GetKeysAsync(iss));
        Assert.Equal(IssuerMetadataResolver.MetadataUrl(iss), stub.Requests[0].RequestUri!.AbsoluteUri);
    }

    private sealed class Following(string location) : HttpMessageHandler
    {
        // A client that follows redirects by itself: the response names another URL.
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var response = Response("{}");
            response.RequestMessage = new HttpRequestMessage(HttpMethod.Get, location);
            return Task.FromResult(response);
        }
    }

    [Fact]
    public async Task ClientThatFollowsRedirectsIsRefused()
    {
        var resolver = new IssuerMetadataResolver(new() { HttpClient = new HttpClient(new Following("https://evil.example/")) });
        var e = await Assert.ThrowsAsync<FetchException>(() => resolver.GetKeysAsync(Iss));
        Assert.Equal(FetchError.RedirectNotAllowed, e.Kind);
    }

    private sealed class Stalled : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => Task.CompletedTask;
        protected override bool TryComputeLength(out long length) { length = 0; return false; }
        protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult<Stream>(new Never());

        private sealed class Never : MemoryStream
        {
            public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
                return 0;
            }
        }
    }

    private sealed class LongSocketException : System.Net.Sockets.SocketException
    {
        public override string Message => new('h', 500);
    }

    [Fact] // DC-355, DC-356, DC-359, DC-360
    public async Task Fetching()
    {
        var limits = new FetchLimits(100) { Timeout = TimeSpan.FromMilliseconds(100) };
        Task Get(Stub stub, string url = "https://a.example/secret?token=t0p") =>
            SafeHttp.GetAsync(stub.Client, url, ["application/json"], limits, default);

        var stalled = await Assert.ThrowsAsync<FetchException>(() =>
            Get(new Stub(_ => new HttpResponseMessage { Content = new Stalled { Headers = { ContentType = new("application/json") } } })));
        Assert.Equal("safehttp: Get: reading body: context deadline exceeded", stalled.Message);

        var failing = await Assert.ThrowsAsync<FetchException>(() =>
            Get(new Stub(r => throw new HttpRequestException("failed for " + r.RequestUri))));
        Assert.Equal("safehttp: Get: request failed", failing.Message);
        var network = await Assert.ThrowsAsync<FetchException>(() => Get(new Stub(_ =>
            throw new HttpRequestException("x", new LongSocketException()))));
        Assert.True(network.Message.Length < 220, network.Message);

        // A body sent compressed anyway is returned as sent, and the cap counts the bytes sent.
        var gzip = new byte[] { 0x1f, 0x8b, 8, 0, 0, 0, 0, 0 };
        var (body, _) = await SafeHttp.GetAsync(new Stub(_ => Response(gzip, "application/json", HttpStatusCode.OK)).Client,
            "https://a.example/", ["application/json"], limits, default);
        Assert.Equal(gzip, body);

        foreach (var url in new[] { "http://a.example/", "https:///x", "https://u@a.example/", "ftp://a.example/" })
        {
            var stub = Serving("{}");
            var e = await Assert.ThrowsAsync<FetchException>(() => Get(stub, url));
            Assert.DoesNotContain("a.example", e.Message);
            Assert.Empty(stub.Requests);
        }
        var insecure = new FetchLimits(100) { AllowHttp = true };
        foreach (var url in new[] { "http:///x", "http://u@a.example/" })
            await Assert.ThrowsAsync<FetchException>(() => SafeHttp.GetAsync(Serving("{}").Client, url, ["application/json"], insecure, default));
    }

    [Fact] // DC-351
    public void DefaultClientUsesNoProxy()
    {
        var handler = (SocketsHttpHandler)typeof(HttpMessageInvoker)
            .GetField("_handler", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
            .GetValue(SafeHttp.DefaultClient)!;
        Assert.False(handler.UseProxy);
        Assert.False(handler.AllowAutoRedirect);
        Assert.Equal(DecompressionMethods.None, handler.AutomaticDecompression);
        Assert.Equal(64, handler.MaxResponseHeadersLength);
    }

    [Theory] // DC-349, DC-350
    [InlineData("10.1.2.3", false)]
    [InlineData("172.16.0.1", false)]
    [InlineData("192.168.1.1", false)]
    [InlineData("169.254.169.254", false)]
    [InlineData("100.64.0.1", false)]
    [InlineData("192.0.2.1", false)]
    [InlineData("224.0.0.1", false)]
    [InlineData("255.255.255.255", false)]
    [InlineData("::1", false)]
    [InlineData("fc00::1", false)]
    [InlineData("fe80::1%1", false)]
    [InlineData("ff02::1", false)]
    [InlineData("2001:db8::1", false)]
    [InlineData("::ffff:127.0.0.1", false)]
    [InlineData("::10.0.0.1", false)]
    [InlineData("64:ff9b::7f00:1", false)]
    [InlineData("2002:0a00:0001::1", false)]
    [InlineData("8.8.8.8", true)]
    [InlineData("100.63.255.255", true)]
    [InlineData("100.128.0.0", true)]
    [InlineData("172.32.0.0", true)]
    [InlineData("2606:4700::1111", true)]
    [InlineData("64:ff9b::808:808", true)]
    public void Addresses(string ip, bool allowed) =>
        Assert.Equal(allowed, Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod.ResolverGuard.IsPublicAddress(IPAddress.Parse(ip)));

    // ---- origin trust list ------------------------------------------------------

    private static async Task<bool> Trusted(string iss, params string[] origins)
    {
        var stub = new Stub(_ => Response("", null, HttpStatusCode.NotFound));
        try
        {
            await Resolver(stub, new() { TrustedIssuerOrigins = origins }).GetKeysAsync(iss);
        }
        catch (IssuerNotSupportedException)
        {
            Assert.Empty(stub.Requests);
            return false;
        }
        catch (FetchException)
        {
        }
        return true;
    }

    [Fact] // DC-198..200
    public async Task TrustList()
    {
        Assert.True(await Trusted("https://anything.example/x"));
        foreach (var entry in new[] { "https://host.example", "https://host.example/", "HTTPS://Host.Example:443" })
        {
            Assert.True(await Trusted("https://HOST.example:443/any/path", entry), entry);
            Assert.False(await Trusted("https://host.example:8443", entry));
            Assert.False(await Trusted("https://sub.host.example", entry));
            Assert.False(await Trusted("https://host.example.evil.example", entry));
        }
        Assert.True(await Trusted("https://a.b.host.example", "https://*.host.example"));
        foreach (var iss in new[]
        {
            "https://host.example", "https://evilhost.example", "https://a.host.example:8443", "https://a.host.example.evil.example",
            "https://[2001:db8::1%25.host.example]",
        })
        {
            Assert.False(await Trusted(iss, "https://*.host.example"), iss);
        }
        Assert.True(await Trusted("https://[2606:4700::1]/x", "https://[2606:4700::1]"));
    }

    [Theory] // DC-201..203, DC-345
    [InlineData("*")]
    [InlineData("http://a.example")]
    [InlineData("a.example")]
    [InlineData("https://a.example/path")]
    [InlineData("https://a.example?q")]
    [InlineData("https://a.example#f")]
    [InlineData("https://u@a.example")]
    [InlineData("https://a.*.example")]
    [InlineData("https://*a.example")]
    [InlineData("https://a.example.")]
    [InlineData("https://a..example")]
    [InlineData("https://é.example")]
    [InlineData("https://a.example:0")]
    [InlineData("https://a.example:0443")]
    [InlineData("https://a.example:65536")]
    [InlineData("https://a.example:x")]
    [InlineData("https://*.[::1]")]
    [InlineData("https://[a.example]")]
    [InlineData("https://")]
    public void BadEntries(string entry)
    {
        var ok = "https://ok.example";
        foreach (var make in new Action[]
        {
            () => new IssuerMetadataResolver(new() { TrustedIssuerOrigins = [ok, entry] }),
            () => new IssuerMetadataResolver(new() { Redirects = RedirectPolicy.To(ok, entry) }),
            () => new HttpTypeMetadataResolver(new() { TrustedPublisherOrigins = [ok, entry] }),
            () => new HttpTypeMetadataResolver(new() { Redirects = RedirectPolicy.To(ok, entry) }),
        })
        {
            var e = Assert.Throws<JoseException>(make);
            Assert.Equal(JoseError.InvalidArgument, e.Code);
            Assert.Contains("[1]", e.Message);
        }
        Assert.Throws<JoseException>(() => new IssuerMetadataResolver(new() { Redirects = RedirectPolicy.To() }));
    }

    // ---- freshness and URIs -----------------------------------------------------

    [Theory] // DC-361..363
    [InlineData("max-age=600", null, null, 600)]
    [InlineData("MAX-AGE=600, private", null, "Accept, accept-encoding", 600)]
    [InlineData("max-age=600", "100", null, 500)]
    [InlineData("max-age=600", "600", null, 0)]
    [InlineData("max-age=600", "junk", null, 600)]
    [InlineData("max-age=99999999999999999999", null, null, 86400)]
    [InlineData("max-age=600, no-store", null, null, 0)]
    [InlineData("no-cache, max-age=600", null, null, 0)]
    [InlineData("max-age=600", null, "Origin", 0)]
    [InlineData("max-age=600", null, "*", 0)]
    [InlineData("x=\", max-age=600\"", null, null, 0)]
    [InlineData("private", null, null, 0)]
    [InlineData("max-age=600, max-age=600", null, null, 0)]
    [InlineData("max-age", null, null, 0)]
    [InlineData("max-age=-1", null, null, 0)]
    public void Freshness(string cacheControl, string? age, string? vary, int seconds)
    {
        var headers = new List<(string, string)> { ("Cache-Control", cacheControl) };
        if (age != null) headers.Add(("Age", age));
        if (vary != null) headers.Add(("Vary", vary));
        var response = Response("", null, HttpStatusCode.OK, [.. headers]);
        Assert.Equal(TimeSpan.FromSeconds(seconds), SafeHttp.Freshness(response));
    }

    [Theory] // DC-365..367
    [InlineData("ftp://ftp.is.co.za/rfc/rfc1808.txt", true)]
    [InlineData("http://www.ietf.org/rfc/rfc2396.txt", true)]
    [InlineData("ldap://[2001:db8::7]/c=GB?objectClass?one", true)]
    [InlineData("mailto:John.Doe@example.com", true)]
    [InlineData("news:comp.infosystems.www.servers.unix", true)]
    [InlineData("tel:+1-816-555-1212", true)]
    [InlineData("telnet://192.0.2.16:80/", true)]
    [InlineData("urn:oasis:names:specification:docbook:dtd:xml:4.1.2", true)]
    [InlineData("did:example:123#k", true)]
    [InlineData("https://ex%C3%A9.example", true)]
    [InlineData("foo://[v1.x]/", true)]
    [InlineData("1http://a", false)]
    [InlineData("no-scheme", false)]
    [InlineData("https://é.example", false)]
    [InlineData("https://a.example/a b", false)]
    [InlineData("https://a.example/%zz", false)]
    [InlineData("https://a.example:8x", false)]
    [InlineData("https://[fe80::1%25eth0]", false)]
    [InlineData("https://[::1", false)]
    [InlineData("https://a.example/#a#b", false)]
    [InlineData("https://[1.2.3.4]", false)]
    [InlineData("https:x", false)]
    [InlineData("https:///x", false)]
    [InlineData("http://@/x", false)]
    public void UriCheck(string uri, bool valid) => Assert.Equal(valid, Uris.Check(uri));

    [Fact] // DC-368
    public void StringOrUri()
    {
        Assert.True(Uris.StringOrUri("any thing é"));
        Assert.True(Uris.StringOrUri("https:x"));
        Assert.False(Uris.StringOrUri("a b:c"));
    }

    // netip.ParseAddr(s).Is6() of Go main, each value run through Go (go-main2, go1.26).
    [Fact] // DC-365..367, review 4853930752
    public void IPv6IsAsNetipReadsIt()
    {
        string[] yes = ["::", "::1", "1::", "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8", "1::8", "::1.2.3.4", "::1.2.3.0", "::ffff:1.2.3.4", "1:2:3:4:5:6:1.2.3.4", "1::1.2.3.4", "fe80::1%eth0", "fe80::1%25eth0", "::1%a%b", "::1.2.3.4%z", "::0.0.0.0", "1:2:3:4:5:6:7:8%z", "1:2:3:4:5:6:7::%z", "A:B:C:D:E:F::", "::ffff:0:1.2.3.4", "0:0:0:0:0:0:1.2.3.4"];
        string[] no = ["1:2:3:4:5:6:7:8::", "::1:2:3:4:5:6:7:8", "::1.2.3.04", "::01.2.3.4", "::1.02.3.4", "::1.2.03.4", "::1.2.3.00", "::1.2.3.256", "::1.2.3", "::1.2.3.4.5", "1:2:3:4:5:1.2.3.4", "1:2:3:4:5:6:7:1.2.3.4", "1.2.3.4", "1.2.3.4::", "::a.2.3.4", "::1234.2.3.4", "12345::", "1:2", "1:2:3:4:5:6:7", ":", ":1", "1:", "::1:", ":::", "1:::2", "1::2::3", "fe80::1%", "%", "%::1", "::1.2.3.04%z", "g::", "1:2:3:4:5:6:7:8:9", "::00.0.0.0", "::0.0.0.0.", "::.1.2.3", "::1..2.3", "::1.2.3.", "0:0:0:0:0:0:0:1.2.3.4", "::1.2.3.4:5", "1.2.3.4:5::"];
        foreach (var s in yes) Assert.True(Uris.IsIPv6(s), s);
        foreach (var s in no) Assert.False(Uris.IsIPv6(s), s);
    }

    // The leading zero in the last octet of an embedded IPv4 passes System.Net.IPAddress and not Go: every check that
    // reads a URI refuses it (internal/uri Check, Valid, StringOrURI, so the iss of Verify and Issue, a status uri, ...).
    [Theory]
    [InlineData("https://[::1.2.3.04]")]
    [InlineData("https://[::1.2.3.04]/path")]
    [InlineData("https://[::01.2.3.4]")]
    [InlineData("https://[::1.02.3.4]")]
    public void LeadingZeroInEmbeddedIPv4IsNotAUri(string uri)
    {
        Assert.False(Uris.Check(uri));
        Assert.False(Uris.Valid(uri));
        Assert.False(Uris.StringOrUri(uri));
        Assert.Null(Url.Parse(uri));
    }

    [Fact]
    public void EmbeddedIPv4WithoutLeadingZeroIsAUri()
    {
        Assert.True(Uris.Check("https://[::1.2.3.4]"));
        Assert.True(Uris.StringOrUri("https://[::ffff:1.2.3.4]/x"));
    }

    // go main TestKeysNamesTheDIDResolverForADID: a did: iss is valid, only not this resolver's, and no request is sent.
    [Fact]
    public async Task DidIssNamesTheDidResolver()
    {
        var stub = new Stub(_ => throw new InvalidOperationException("no request is sent for a did: iss"));
        var resolver = new IssuerMetadataResolver(new IssuerMetadataResolverOptions { HttpClient = stub.Client });
        var e = await Assert.ThrowsAsync<IssuerNotSupportedException>(() => resolver.GetKeysAsync("did:example:123"));
        Assert.Equal("issuerkey: issuer not supported: issuermeta: iss is a DID; use DidResolver for a DID iss", e.Message);
        Assert.Empty(stub.Requests);
        Assert.Throws<IssuerNotSupportedException>(() => IssuerMetadataResolver.MetadataUrl("did:example:123"));
    }
}
