using System.IO.Compression;
using System.Net;
using Pila.CredentialSdk.DidComm.Credential.DigitalCredential;
using Pila.CredentialSdk.DidComm.Credential.Jose;
using Xunit;
using static Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential.Shared;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential;

public class StatusListTests
{
    private const string Uri1 = "https://status.example/lists/1";
    private static readonly long T = Now.ToUnixTimeSeconds();
    private static readonly byte[] Draft2 = [0xc9, 0x44, 0xf9]; // values 1,2,0,3,0,1,0,1,1,2,3,3

    private static void Bad(JoseError code, Action action) => IsJose(code, Assert.Throws<InvalidOperationException>(action));

    [Fact] // DC-248
    public void Draft42Examples()
    {
        foreach (var (bits, lst, bytes, values) in new[]
        {
            (1, "eNrbuRgAAhcBXQ", new byte[] { 0xb9, 0xa3 }, new[] { 1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1 }),
            (2, "eNo76fITAAPfAgc", Draft2, new[] { 1, 2, 0, 3, 0, 1, 0, 1, 1, 2, 3, 3 }),
        })
        {
            var list = StatusList.Decode(lst, bits);
            Assert.Equal(bytes, list.Bytes());
            Assert.Equal(values, Enumerable.Range(0, values.Length).Select(list.Get));
            Assert.Equal(bytes, StatusList.Decode(StatusList.FromBytes(bytes, bits).Encode(), bits).Bytes());
        }
    }

    [Theory] // DC-249
    [InlineData(1, 114, 0b0010_0000)]
    [InlineData(2, 229, 0b0000_0100)]
    [InlineData(4, 458, 0b0001_0000)]
    [InlineData(8, 917, 0b0000_0001)]
    public void Index917(int bits, int at, byte value)
    {
        var list = StatusList.New(1024, bits);
        list.Set(917, (1 << bits) - 1);
        list.Set(917, 1);
        var want = new byte[1024 * bits / 8];
        want[at] = value;
        Assert.Equal(want, list.Bytes());
        Assert.Equal((0, 1, 0), (list.Get(916), list.Get(917), list.Get(918)));
    }

    [Fact] // DC-250
    public void AppendixC()
    {
        foreach (var (bits, set, lst) in Fixtures.StatusListAppendixC)
        {
            var list = StatusList.Decode(lst, bits);
            Assert.Equal((1 << 20) * bits / 8, list.Bytes().Length);
            var want = StatusList.New(1 << 20, bits);
            foreach (var (index, value) in set) want.Set(index, value);
            Assert.Equal(want.Bytes(), list.Bytes());
            Assert.Equal(list.Bytes(), StatusList.Decode(list.Encode(), bits).Bytes());
        }
    }

    private static byte[] Zlib(int length)
    {
        using var output = new MemoryStream();
        using (var z = new ZLibStream(output, CompressionLevel.Fastest, leaveOpen: true))
        {
            var chunk = new byte[1 << 20];
            for (var left = length; left > 0; left -= chunk.Length) z.Write(chunk, 0, Math.Min(left, chunk.Length));
        }
        return output.ToArray();
    }

    [Fact] // DC-251..254
    public void Decoding()
    {
        var good = JoseJson.DecodeSegment("eNrbuRgAAhcBXQ");
        void Malformed(byte[] raw) => Bad(JoseError.Malformed, () => StatusList.Decode(JoseJson.EncodeSegment(raw), 1));
        Malformed([0, 0, 1, 2]);
        Malformed([0x78, 0xbb, 0, 0, 0, 0]); // preset dictionary
        Malformed([.. good[..^1], (byte)(good[^1] ^ 1)]); // Adler-32
        Malformed(good[..^2]); // truncated
        Malformed(good[..2]);
        Malformed([]);
        Bad(JoseError.Malformed, () => StatusList.Decode("eNr+", 1));
        Bad(JoseError.Malformed, () => StatusList.Decode("eNrbuRgAAhcBXQ", 3));
        Assert.Equal(16 << 20, StatusList.Decode(JoseJson.EncodeSegment(Zlib(16 << 20)), 1).Bytes().Length);
        Malformed(Zlib((16 << 20) + 1));
        Malformed(Zlib(1 << 30)); // a bomb is cut while inflating
        Assert.Equal([0xb9, 0xa3], StatusList.Decode(JoseJson.EncodeSegment([.. good, 1, 2, 3]), 1).Bytes());
    }

    [Fact] // DC-255..257
    public void Bounds()
    {
        Bad(JoseError.InvalidArgument, () => StatusList.New(8, 3));
        Bad(JoseError.InvalidArgument, () => StatusList.New(-1, 1));
        Bad(JoseError.InvalidArgument, () => StatusList.New((16 << 20) * 8 + 1, 1));
        Bad(JoseError.InvalidArgument, () => StatusList.FromBytes([], 5));
        Assert.Equal(2, StatusList.New(9, 1).Bytes().Length);
        Assert.Single(StatusList.New(1, 4).Bytes());
        var empty = StatusList.New(0, 1);
        Assert.Empty(StatusList.Decode(empty.Encode(), 1).Bytes());
        Assert.Empty(StatusList.Decode(Fixtures.GoEmptyLst, 1).Bytes());
        var list = StatusList.New(8, 2);
        Bad(JoseError.InvalidArgument, () => list.Get(8));
        Bad(JoseError.InvalidArgument, () => list.Get(-1));
        Bad(JoseError.InvalidArgument, () => list.Set(8, 0));
        Bad(JoseError.InvalidArgument, () => list.Set(0, 4));
        Bad(JoseError.InvalidArgument, () => list.Set(0, -1));
    }

    // ---- token ------------------------------------------------------------------

    private static StatusListTokenClaims Claims() => new()
    {
        Sub = Uri1,
        IssuedAt = DateTimeOffset.FromUnixTimeSeconds(1700000000),
        Expiry = DateTimeOffset.FromUnixTimeSeconds(1800000000),
        Ttl = TimeSpan.FromMilliseconds(43200500),
        Other = new Dictionary<string, object?> { ["iss"] = Iss },
    };

    [Fact] // DC-258, DC-259, DC-263: the same header and payload bytes Go signs, apart from lst
    public async Task IssuedTokenMatchesGo()
    {
        var list = StatusList.FromBytes([0xb9, 0xa3], 1);
        var token = await list.IssueTokenAsync(Claims(), Signing);
        var (header, payload) = Jws.Verify(token, IssuerPublic);
        Assert.Equal("""{"alg":"ES256","kid":"k1","typ":"statuslist+jwt"}""", ToJson(header));
        var go = System.Text.Encoding.UTF8.GetString(Jws.Verify(Fixtures.GoStatusToken, IssuerPublic).Payload);
        var goLst = (string)((Dictionary<string, object?>)Obj(go)["status_list"]!)["lst"]!;
        Assert.Equal(go.Replace(goLst, list.Encode()), System.Text.Encoding.UTF8.GetString(payload));
        Assert.Contains("\"ttl\":43200.5}", go);

        var minimal = await list.IssueTokenAsync(new StatusListTokenClaims { Sub = "urn:list", IssuedAt = Now }, Signing);
        Assert.Equal(["iat", "status_list", "sub"], Obj(System.Text.Encoding.UTF8.GetString(Jws.Verify(minimal, IssuerPublic).Payload)).Keys.Order());
    }

    [Fact] // DC-260..262
    public async Task TokenRefused()
    {
        var list = StatusList.New(8, 1);
        var bad = new List<StatusListTokenClaims>
        {
            Claims() with { Sub = "not a uri" }, Claims() with { Sub = "https:x" }, Claims() with { Sub = "" },
            Claims() with { IssuedAt = default }, Claims() with { Ttl = TimeSpan.FromSeconds(-1) },
            Claims() with { Other = Obj("""{"nbf":"x"}""") },
            Claims() with { Other = new Dictionary<string, object?> { ["x"] = new object() } },
        };
        bad.AddRange(new[] { "sub", "iat", "exp", "ttl", "status_list" }
            .Select(n => Claims() with { Other = new Dictionary<string, object?> { [n] = 1 } }));
        foreach (var claims in bad)
        {
            var e = await Assert.ThrowsAsync<JoseException>(() => list.IssueTokenAsync(claims, Signing));
            Assert.Equal(JoseError.InvalidArgument, e.Code);
        }
        var wrong = await Assert.ThrowsAsync<JoseException>(() =>
            list.IssueTokenAsync(Claims(), new IssuerSigningKey(HolderSigner, IssuerPublic)));
        Assert.Equal(JoseError.SelfCheck, wrong.Code);
        var reference = new StatusRef(Uri1, 0);
        reference.Validate();
        Assert.Throws<JoseException>(() => (reference with { Index = -1 }).Validate());
        Assert.Throws<JoseException>(() => (reference with { Uri = "x" }).Validate());
    }

    // ---- checker ----------------------------------------------------------------

    private static string ListToken(string? claims = null, string? payload = null, string typ = "statuslist+jwt", byte[]? bytes = null, int bits = 2,
        Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters? key = null, string kid = "k1")
    {
        var lst = StatusList.FromBytes(bytes ?? Draft2, bits).Encode();
        payload ??= $"{{\"sub\":\"{Uri1}\",\"iat\":{T}{claims},\"status_list\":{{\"bits\":{bits},\"lst\":\"{lst}\"}}}}";
        return Token(payload, header: $"{{\"alg\":\"ES256\",\"typ\":\"{typ}\",\"kid\":\"{kid}\"}}", key: key).TrimEnd('~');
    }

    private static Stub Serve(Func<string> token, string? contentType = "application/statuslist+jwt") => new(_ => Response(token(), contentType));

    private static StatusChecker Checker(Stub stub, StatusCheckerOptions? options = null, Func<DateTimeOffset>? now = null)
    {
        var checker = new StatusChecker((options ?? new StatusCheckerOptions()) with { Issuers = options?.Issuers ?? Issuers, HttpClient = stub.Client });
        checker.Now = now ?? (() => Now);
        return checker;
    }

    private static Task<byte> Get(StatusChecker checker, long index = 0, string iss = Iss, string uri = Uri1) =>
        checker.GetStatusAsync(new StatusRef(uri, index), iss);

    [Fact] // DC-264, DC-265
    public async Task Values()
    {
        var checker = Checker(Serve(() => ListToken()));
        foreach (var (index, want) in new[] { (0, 1), (1, 2), (2, 0), (3, 3) }) Assert.Equal(want, await Get(checker, index));
        var e = await Assert.ThrowsAsync<StatusListException>(() => Get(checker, 12));
        Assert.Equal(StatusListError.IndexOutOfBounds, e.Kind);
        e = await Assert.ThrowsAsync<StatusListException>(() => Get(Checker(Serve(() => ListToken(bytes: []))), 0));
        Assert.Equal(StatusListError.IndexOutOfBounds, e.Kind);
        e = await Assert.ThrowsAsync<StatusListException>(() => Get(checker, long.MaxValue));
        Assert.Equal(StatusListError.IndexOutOfBounds, e.Kind);
    }

    [Fact] // interop: a token Go signed
    public async Task ReadsGoToken()
    {
        var checker = Checker(Serve(() => Fixtures.GoStatusToken));
        Assert.Equal(1, await Get(checker, 0));
        Assert.Equal(0, await Get(checker, 1));
        Assert.Equal(1, await Get(checker, 15));
    }

    [Theory] // DC-266..272, DC-274, DC-275
    [InlineData("SubjectMismatch", """{"sub":"https://status.example/lists/2","iat":1700000100}""")]
    [InlineData("SubjectMismatch", """{"iat":1700000100}""")]
    [InlineData("IssuerMismatch", """{"sub":"https://status.example/lists/1","iat":1700000100,"iss":"https://other.example"}""")]
    [InlineData("IssuerMismatch", """{"sub":"https://status.example/lists/1","iat":1700000100,"iss":1}""")]
    [InlineData("Expired", """{"sub":"https://status.example/lists/1","iat":1700000000,"exp":1700000000}""")]
    [InlineData("NotYetValid", """{"sub":"https://status.example/lists/1","iat":1700000100,"nbf":1700000200}""")]
    [InlineData("Audience", """{"sub":"https://status.example/lists/1","iat":1700000100,"aud":"x"}""")]
    [InlineData("Malformed", """{"sub":"https://status.example/lists/1","iat":1700000100,"aud":1}""")]
    [InlineData("Malformed", """{"sub":"https://status.example/lists/1"}""")]
    [InlineData("Malformed", """{"sub":"https://status.example/lists/1","iat":"1700000100"}""")]
    [InlineData("Malformed", """{"sub":"https://status.example/lists/1","iat":1700000100,"ttl":0}""")]
    [InlineData("Malformed", """{"sub":"https://status.example/lists/1","iat":1700000100,"ttl":-5}""")]
    [InlineData("Malformed", """{"sub":"https://status.example/lists/1","iat":1700000100,"ttl":"5"}""")]
    [InlineData("Malformed", """{"sub":"https://status.example/lists/1","iat":1700000100,"ttl":1e400}""")]
    [InlineData("Malformed", """{"sub":"https://status.example/lists/1","iat":1700000100,"status_list":1}""")]
    [InlineData("Malformed", """{"sub":"https://status.example/lists/1","iat":1700000100,"status_list":{"bits":"1","lst":"eNrbuRgAAhcBXQ"}}""")]
    [InlineData("Malformed", """{"sub":"https://status.example/lists/1","iat":1700000100,"status_list":{"bits":3,"lst":"eNrbuRgAAhcBXQ"}}""")]
    [InlineData("Malformed", """{"sub":"https://status.example/lists/1","iat":1700000100,"status_list":{"bits":1,"lst":1}}""")]
    [InlineData("Malformed", """{"sub":"https://status.example/lists/1","iat":1700000100,"status_list":{"bits":1,"lst":"!!"}}""")]
    [InlineData("Malformed", """{"sub":"https://status.example/lists/1","iat":1700000100,"status_list":{"bits":1,"lst":"AAAA"}}""")]
    [InlineData("Malformed", """{"sub":"https://status.example/lists/1","sub":"https://status.example/lists/1","iat":1700000100}""")]
    public async Task BadClaims(string want, string payload)
    {
        // Claims without their own status_list get a good one, so only the fault named is there.
        if (!payload.Contains("status_list\":")) payload = payload[..^1] + ""","status_list":{"bits":1,"lst":"eNrbuRgAAhcBXQ"}}""";
        var e = await Assert.ThrowsAnyAsync<Exception>(() => Get(Checker(Serve(() => ListToken(payload: payload)))));
        var got = e switch
        {
            StatusListException s => s.Kind.ToString(),
            JoseException j => j.Code.ToString(),
            _ => e.InnerException is JoseException j ? j.Code.ToString() : e.GetType().Name,
        };
        Assert.Equal(want, got);
    }

    [Fact] // DC-267, DC-269, DC-276..279
    public async Task SignatureTypeAndConfig()
    {
        var e = await Assert.ThrowsAsync<StatusListException>(() => Get(Checker(Serve(() => ListToken(typ: "dc+sd-jwt")))));
        Assert.Equal(StatusListError.TokenType, e.Kind);
        IsJose(JoseError.BadSignature, await Assert.ThrowsAsync<JoseException>(() => Get(Checker(Serve(() => ListToken(key: HolderPrivate))))));
        await Assert.ThrowsAsync<InvalidOperationException>(() => Get(Checker(Serve(() => ListToken(kid: "other")))));
        await Assert.ThrowsAsync<JoseException>(() => Get(Checker(Serve(() => "not a jws"))));

        var k = EcKeys.PrivateKey(EcKeys.Secp256k1, [7]);
        var list = StatusList.FromBytes(Draft2, 2);
        var es256k = await list.IssueTokenAsync(new StatusListTokenClaims { Sub = Uri1, IssuedAt = Now },
            new IssuerSigningKey(JwsSigner.PrivateKey(k), EcKeys.PublicKeyOf(k)));
        var k1Issuers = new Resolver(_ => [new IssuerPublicKey("k1", EcKeys.PublicKeyOf(k))]);
        Assert.Equal(1, await Get(Checker(Serve(() => es256k), new() { Issuers = k1Issuers })));
        IsJose(JoseError.AlgNotAllowed, await Assert.ThrowsAsync<JoseException>(() =>
            Get(Checker(Serve(() => es256k), new() { Issuers = k1Issuers, AllowedAlgs = [Jws.ES256] }))));

        var config = Assert.Throws<JoseException>(() => new StatusChecker(new() { Issuers = Issuers, AllowedAlgs = ["RS256"] }));
        Assert.Equal(JoseError.InvalidArgument, config.Code);
        IsJose(JoseError.UnsupportedAlg, config);
        Assert.Throws<JoseException>(() => new StatusChecker(new()));
        Assert.Throws<JoseException>(() => new StatusChecker(new() { Issuers = Issuers, ClockSkew = TimeSpan.FromSeconds(-1) }));
        Assert.Throws<JoseException>(() => new StatusChecker(new() { Issuers = Issuers, MaxAge = TimeSpan.FromSeconds(-1) }));

        var curve = Org.BouncyCastle.Asn1.Sec.SecNamedCurves.GetByName("secp384r1");
        var p384 = new Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters(curve.G,
            new Org.BouncyCastle.Crypto.Parameters.ECDomainParameters(curve.Curve, curve.G, curve.N, curve.H));
        var checker = Checker(Serve(() => ListToken()), new() { Issuers = new Resolver(_ => [new IssuerPublicKey("k1", p384)]) });
        var key = await Assert.ThrowsAsync<JoseException>(() => Get(checker));
        Assert.Equal(JoseError.InvalidArgument, key.Code);
        IsJose(JoseError.UnsupportedKey, key);
        var credential = Token(Plain($",\"status\":{{\"status_list\":{{\"idx\":0,\"uri\":\"{Uri1}\"}}}}"));
        var calls = 0;
        // The credential's key is good, the one for the status token is not.
        var twoFaced = new Resolver(_ => [new IssuerPublicKey("k1", ++calls == 1 ? IssuerPublic : p384)]);
        var policy = await Assert.ThrowsAsync<DcPolicyException>(() => Verify(credential,
            new VerifyOptions { Now = Now, StatusChecker = Checker(Serve(() => ListToken()), new() { Issuers = twoFaced }) }, twoFaced));
        IsJose(JoseError.UnsupportedKey, policy);
    }

    [Fact] // DC-062, DC-122: Verify with a real checker
    public async Task VerifyRevoked()
    {
        var credential = await Issue(Request() with { Status = new StatusRef(Uri1, 0) });
        var e = await Rejects(DigitalCredentialCode.Revoked, credential.Serialize(),
            new VerifyOptions { Now = Now, StatusChecker = Checker(Serve(() => ListToken())) });
        Assert.NotNull(e);
    }

    [Fact] // DC-273, DC-280
    public async Task SkewAndMaxAge()
    {
        var future = ListToken(payload: $"{{\"sub\":\"{Uri1}\",\"iat\":{T + 61},\"status_list\":{{\"bits\":1,\"lst\":\"eNrbuRgAAhcBXQ\"}}}}");
        var e = await Assert.ThrowsAsync<StatusListException>(() => Get(Checker(Serve(() => future))));
        Assert.Equal(StatusListError.IssuedInFuture, e.Kind);
        await Get(Checker(Serve(() => future), new() { ClockSkew = TimeSpan.FromSeconds(61) }));

        var stub = Serve(() => ListToken(""","ttl":3600"""));
        var now = Now;
        var checker = Checker(stub, new() { MaxAge = TimeSpan.FromSeconds(100) }, () => now);
        await Get(checker);
        now = Now.AddSeconds(159);
        await Get(checker);
        Assert.Single(stub.Requests);
        // At MaxAge + skew it leaves the cache; one second later it is too old.
        now = Now.AddSeconds(160);
        await Get(checker);
        Assert.Equal(2, stub.Requests.Count);
        now = Now.AddSeconds(161);
        e = await Assert.ThrowsAsync<StatusListException>(() => Get(checker));
        Assert.Equal(StatusListError.TooOld, e.Kind);
    }

    [Fact] // DC-281
    public async Task ExpiresWhileDecoding()
    {
        var token = ListToken($",\"exp\":{T + 1}");
        var calls = 0;
        // fetched, claims, age and cache reads see Now; the check after decoding is an hour later.
        var checker = Checker(Serve(() => token), now: () => ++calls <= 4 ? Now : Now.AddHours(1));
        IsJose(JoseError.Expired, await Assert.ThrowsAsync<JoseException>(() => Get(checker)));
    }

    [Fact] // DC-282..284
    public async Task Schemes()
    {
        var stub = Serve(() => ListToken());
        foreach (var uri in new[] { "http://status.example/1", "http://user:pw@status.example/1?secret=1", "https://user@status.example/1", "urn:list" })
        {
            var e = await Assert.ThrowsAsync<StatusListException>(() => Get(Checker(stub), uri: uri));
            Assert.Equal(StatusListError.UriNotSupported, e.Kind);
            Assert.DoesNotContain("secret", e.Message);
        }
        Assert.Empty(stub.Requests);
        var down = new Stub(_ => Redirect("http://status.example/x"));
        var refused = await Assert.ThrowsAsync<FetchException>(() => Get(Checker(down)));
        Assert.Equal(FetchError.RedirectTargetNotAllowed, refused.Kind);

        const string http = "http://status.example/1";
        var token = ListToken(payload: $"{{\"sub\":\"{http}\",\"iat\":{T},\"status_list\":{{\"bits\":1,\"lst\":\"eNrbuRgAAhcBXQ\"}}}}");
        var insecure = new Stub(r => r.RequestUri!.AbsolutePath == "/1" ? Redirect("http://status.example/2") : Response(token));
        Assert.Equal(1, await Get(Checker(insecure, new() { InsecureHttp = true }), uri: http));
        foreach (var uri in new[] { "urn:list", "http://u@status.example/1" })
            await Assert.ThrowsAsync<StatusListException>(() => Get(Checker(stub, new() { InsecureHttp = true }), uri: uri));
    }

    [Fact] // DC-285..288
    public async Task Fetching()
    {
        var blocked = new StatusChecker(new() { Issuers = Issuers });
        var e = await Assert.ThrowsAsync<FetchException>(() => Get(blocked, uri: "https://127.0.0.1:1/list"));
        Assert.Equal(FetchError.AddressBlocked, e.Kind);
        async Task Fails(FetchError kind, Stub stub) => Assert.Equal(kind, (await Assert.ThrowsAsync<FetchException>(() => Get(Checker(stub)))).Kind);
        await Fails(FetchError.BodyTooLarge, Serve(() => new string('a', (1 << 20) + 1)));
        var hop = 0;
        await Fails(FetchError.TooManyRedirects, new Stub(_ => Redirect("/" + ++hop)));
        var notFound = await Assert.ThrowsAsync<FetchException>(() => Get(Checker(new Stub(_ => Response("", null, HttpStatusCode.NotFound)))));
        Assert.Equal(404, notFound.StatusCode);
        var elsewhere = new Stub(r => r.RequestUri!.Host == "status.example" ? Redirect("https://cdn.example/x") : Response(ListToken(), "text/plain"));
        Assert.Equal(1, await Get(Checker(elsewhere)));
        Assert.Equal("application/statuslist+jwt", string.Join(",", elsewhere.Requests[0].Headers.NonValidated["Accept"]));
        IsJose(JoseError.Malformed, await Assert.ThrowsAsync<JoseException>(() => Get(Checker(Serve(() => "<html>.a.b</html>", "text/html")))));
    }

    [Fact] // DC-289..292
    public async Task Cache()
    {
        var now = Now;
        var stub = Serve(() => ListToken(""","ttl":100"""));
        var checker = Checker(stub, now: () => now);
        await Get(checker);
        await Get(checker);
        Assert.Single(stub.Requests);
        // One issuer's list never answers for another.
        await Get(checker, iss: "https://other.example");
        Assert.Equal(2, stub.Requests.Count);
        now = Now.AddSeconds(100);
        await Get(checker);
        Assert.Equal(3, stub.Requests.Count);

        async Task<int> Fetches(string claims, int after)
        {
            var served = Serve(() => ListToken(claims));
            var time = Now;
            var c = Checker(served, now: () => time);
            await Get(c);
            time = Now.AddSeconds(after);
            await Get(c);
            return served.Requests.Count;
        }
        Assert.Equal(2, await Fetches($",\"ttl\":1000,\"exp\":{T + 10}", 10)); // exp wins
        Assert.Equal(1, await Fetches(""","ttl":1e12""", 86399));
        Assert.Equal(2, await Fetches(""","ttl":1e12""", 86400));
        Assert.Equal(2, await Fetches("", 0)); // no ttl, not cached

        var bytes = new byte[] { 1 };
        var growing = Serve(() => ListToken(""","ttl":100""", bytes: bytes, bits: 1));
        var g = Checker(growing);
        await Get(g);
        bytes = [1, 1];
        Assert.Equal(1, await Get(g, 8));
        await Get(g, 8);
        Assert.Equal(2, growing.Requests.Count);
        await Assert.ThrowsAsync<StatusListException>(() => Get(g, 16));
        Assert.Equal(3, growing.Requests.Count);
    }

    [Fact] // DC-293, DC-294
    public async Task CacheBudgetAndOrder()
    {
        var stub = new Stub(r => Response(ListToken(payload:
            $"{{\"sub\":\"{r.RequestUri}\",\"iat\":{T},\"ttl\":{(r.RequestUri!.AbsolutePath == "/a" ? 10 : 100)},\"status_list\":{{\"bits\":1,\"lst\":\"eNrbuRgAAhcBXQ\"}}}}")));
        var checker = new StatusChecker(new() { Issuers = Issuers, HttpClient = stub.Client }, 350);
        var now = Now;
        checker.Now = () => now;
        await Get(checker, uri: "https://s.example/a");
        await Get(checker, uri: "https://s.example/b"); // no room, a is live
        await Get(checker, uri: "https://s.example/a");
        await Get(checker, uri: "https://s.example/b");
        Assert.Equal(3, stub.Requests.Count);
        now = Now.AddSeconds(10);
        await Get(checker, uri: "https://s.example/b");
        await Get(checker, uri: "https://s.example/b");
        Assert.Equal(4, stub.Requests.Count);

        // An older token never replaces a live newer one.
        var cache = new FreshCache<string, string>(100);
        cache.Store("k", "newer", 1, Now.AddSeconds(5), Now.AddHours(1), Now);
        cache.Store("k", "older", 1, Now, Now.AddHours(1), Now);
        Assert.True(cache.TryGet("k", Now, out var value, out _));
        Assert.Equal("newer", value);
    }

    private sealed class Gate : HttpMessageHandler
    {
        public readonly List<TaskCompletionSource<HttpResponseMessage>> Waiting = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var source = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
            lock (Waiting) Waiting.Add(source);
            var response = await source.Task;
            response.RequestMessage = request;
            return response;
        }
    }

    [Fact] // DC-295
    public async Task ConcurrentFetchesOutOfOrder()
    {
        string Valid(long iat, byte first) => ListToken(payload:
            $"{{\"sub\":\"{Uri1}\",\"iat\":{iat},\"ttl\":100,\"status_list\":{{\"bits\":8,\"lst\":\"{StatusList.FromBytes([first], 8).Encode()}\"}}}}");
        var gate = new Gate();
        var checker = new StatusChecker(new() { Issuers = Issuers, HttpClient = new HttpClient(gate) });
        checker.Now = () => Now;
        var first = Get(checker);
        var second = Get(checker);
        Assert.Equal(2, gate.Waiting.Count);
        gate.Waiting[1].SetResult(Response(Valid(T, 2)));
        Assert.Equal(2, await second);
        gate.Waiting[0].SetResult(Response(Valid(T - 10, 1))); // an older list arrives late
        Assert.Equal(2, await first);
        Assert.Equal(2, await Get(checker));
        Assert.Equal(2, gate.Waiting.Count);
    }
}
