using System.Runtime.CompilerServices;
using Pila.CredentialSdk.DidComm.Credential.Jose;
using Xunit;
using static Pila.CredentialSdk.DidComm.Tests.Credential.Jose.Shared;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Jose;

public class SdJwtTests
{
    private static IReadOnlyList<object?> P(params object?[] path) => path;

    private static Dictionary<string, object?> PayloadOf(string jwt) => JoseJson.DecodeObject(Jws.UnverifiedPayload(jwt));

    private static List<Dictionary<string, object?>> Examples([CallerFilePath] string here = "") =>
        ((List<object?>)JoseJson.Decode(File.ReadAllBytes(Path.Combine(Path.GetDirectoryName(here)!, "rfc9901-examples.json")))!)
        .Cast<Dictionary<string, object?>>().ToList();

    private static (string Encoded, string Digest) D(string json)
    {
        var encoded = Seg(json);
        return (encoded, KeyBinding.SdHash(encoded));
    }

    private static Recreated Recreate(string payload, params string[] disclosures) => SelectiveDisclosure.Recreate(Obj(payload), disclosures);

    [Fact] // JO-106, JO-107
    public void SplitLimits()
    {
        string OfLength(int n) => "a.b.c~" + new string('x', n - 7) + "~";
        SelectiveDisclosure.Split(OfLength(1 << 20));
        Throws(JoseError.Malformed, () => SelectiveDisclosure.Split(OfLength((1 << 20) + 1)));
        string Many(int n) => "a.b.c~" + string.Concat(Enumerable.Range(0, n).Select(i => i + "~"));
        Assert.Equal(1000, SelectiveDisclosure.Split(Many(1000)).Disclosures.Count);
        Throws(JoseError.Malformed, () => SelectiveDisclosure.Split(Many(1001)));
        Throws(JoseError.Malformed, () => SelectiveDisclosure.Recreate(Obj("{}"), Enumerable.Range(0, 1001).Select(i => i.ToString()).ToList()));
    }

    [Fact] // JO-113, JO-116, JO-130
    public void RfcExamples()
    {
        var d = SelectiveDisclosure.ParseDisclosure("WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0");
        Assert.Equal(("family_name", (object)"Möbius", "X9yH0Ajrdm1Oij4tWso9UzzKJvPoDxwmuEcO3XAdRC0"), (d.Name, d.Value, d.Digest));
        var examples = Examples();
        Assert.True(examples.Count >= 5);
        foreach (var ex in examples)
        {
            var (jwt, disclosures, _) = SelectiveDisclosure.Split((string)ex["presentation"]!);
            var payload = PayloadOf(jwt);
            var before = Text(payload);
            var claims = SelectiveDisclosure.Recreate(payload, disclosures).Claims;
            Assert.Equal(Text(ex["processed_payload"]), Text(claims));
            Assert.Equal(before, Text(payload));
            Assert.DoesNotContain("\"_sd", Text(claims));
        }
    }

    [Fact] // JO-117..JO-129: spot checks on top of the Go vectors
    public void UnreferencedAreNotParsedAndEmptyObjectStays()
    {
        var e = Throws(JoseError.Malformed, () => Recreate("{}", "!!not base64"));
        Assert.Contains("references", e.Message);
        var r = Recreate("{\"o\":{\"_sd\":[\"nothing\"]},\"a\":[{\"...\":\"none\"}]}");
        Assert.Equal("{\"a\":[],\"o\":{}}", Text(r.Claims));
    }

    [Fact] // JO-131, JO-132, JO-133, JO-134
    public void PathQueriesAndIssuedTree()
    {
        var claims = Obj("{\"a\":{\"b\":{\"c\":1,\"d\":2},\"plain\":3},\"other\":{\"b\":{\"c\":1}},\"list\":[10,20,{\"x\":30}],\"top\":true}");
        var (payload, ds) = SelectiveDisclosure.Conceal(claims, new[]
        {
            P("a"), P("a", "b"), P("a", "b", "c"), P("other", "b", "c"), P("list", 0), P("list", 2, "x"),
        });
        // Withhold list[0].
        var sent = ds.Where(x => !(x.ArrayElement && Equals(x.Value, new JsonNumber("10")))).Select(x => x.Encoded).ToList();
        var r = SelectiveDisclosure.Recreate(payload, sent);
        Assert.Equal("{\"a\":{\"b\":{\"c\":1,\"d\":2},\"plain\":3},\"list\":[20,{\"x\":30}],\"other\":{\"b\":{\"c\":1}},\"top\":true}", Text(r.Claims));

        Assert.Equal(new[] { "a", "b", "c" }, r.Disclosures(P("a", "b", "c"))!.Select(x => x.Name));
        Assert.Equal(new[] { "a" }, r.Disclosures(P("a", "plain"))!.Select(x => x.Name));
        Assert.Equal(new[] { "x" }, r.Disclosures(P("list", 1, "x"))!.Select(x => x.Name));
        Assert.Empty(r.Disclosures(P("top"))!);
        Assert.Null(r.Disclosures(P("missing")));
        Assert.Null(r.Disclosures(P()));
        Assert.Null(r.Disclosures(P("list", 1L)));
        Assert.Null(r.Disclosures(P("list", -1)));

        Assert.True(r.Disclosed(P("a", "b", "d")));   // inside a concealed object
        Assert.True(r.Disclosed(P("other")));          // holds a concealed child
        Assert.False(r.Disclosed(P("top")));
        Assert.False(r.Disclosed(P("list", 0)));
        Assert.False(r.Disclosed(P("nope")));

        var list = r.Issued.Fields!["list"];
        Assert.Equal(3, list.Elements!.Count);
        Assert.True(list.Elements[0].Hidden);
        Assert.Null(list.Elements[0].Value);
        Assert.False(list.Elements[1].Disclosed);
        Assert.True(list.Elements[2].Fields!["x"].Disclosed);
        Assert.True(r.Issued.Fields["a"].Disclosed);
        Assert.False(r.Issued.Fields["a"].Fields!["plain"].Disclosed);
        var hidden = SelectiveDisclosure.Recreate(payload, new List<string>()).Issued;
        Assert.Equal(1, hidden.HiddenFields);
    }

    private static IEnumerable<List<object?>> SdArrays(object? v)
    {
        if (v is Dictionary<string, object?> o)
        {
            if (o.TryGetValue("_sd", out var sd)) yield return (List<object?>)sd!;
            foreach (var child in o.Values.SelectMany(SdArrays)) yield return child;
        }
        else if (v is List<object?> l)
        {
            foreach (var child in l.SelectMany(SdArrays)) yield return child;
        }
    }

    [Fact] // JO-135, JO-136, JO-143, JO-144, JO-145
    public void ConcealRoundTrip()
    {
        const string json = "{\"address\":{\"city\":\"x\",\"geo\":{\"lat\":1}},\"list\":[\"a\",\"b\"],\"name\":\"n\"}";
        var claims = Obj(json);
        var paths = new[] { P("name"), P("list", 1), P("address"), P("address", "geo"), P("list", 0), P("address", "city") };
        var (payload, ds) = SelectiveDisclosure.Conceal(claims, paths, new ConcealOptions { MinDigests = 3 });
        Assert.Equal(json, Text(claims));
        Assert.Equal("sha-256", payload["_sd_alg"]);
        // Deeper first, then by name before index.
        Assert.Equal(new[] { "city", "geo", "", "", "address", "name" }, ds.Select(d => d.Name));
        Assert.Equal(new object?[] { "a", "b" }, ds.Where(d => d.ArrayElement).Select(d => d.Value));
        var r = SelectiveDisclosure.Recreate(payload, ds.Select(d => d.Encoded).ToList());
        Assert.Equal(json, Text(r.Claims));
        Assert.Equal(3, ((List<object?>)payload["list"]!).Count);
        var geo = (Dictionary<string, object?>)ds.Single(d => d.Name == "geo").Value!;
        var allSd = SdArrays(payload).Concat(ds.SelectMany(d => SdArrays(d.Value))).ToList();
        Assert.All(allSd, sd => Assert.True(sd.Count >= 3));
        Assert.All(allSd, sd => Assert.Equal(sd.Cast<string>().Order(StringComparer.Ordinal), sd.Cast<string>()));
        Assert.Equal(3, ((List<object?>)geo["_sd"]!).Count);
        Assert.All(ds, d => Assert.Equal(16, JoseJson.DecodeSegment(d.Salt).Length));
        Assert.All(allSd.SelectMany(x => x.Cast<string>()), x => Assert.Equal(32, JoseJson.DecodeSegment(x).Length));

        var (noArray, _) = SelectiveDisclosure.Conceal(claims, new[] { P("list", 0) }, new ConcealOptions { MinDigests = 3, NoArrayDecoys = true });
        var list = (List<object?>)noArray["list"]!;
        Assert.Equal(2, list.Count);
        Assert.Single(list.OfType<Dictionary<string, object?>>());

        // Array decoys land anywhere, not only at the end.
        var positions = Enumerable.Range(0, 60).Select(_ =>
        {
            var (p, d) = SelectiveDisclosure.Conceal(Obj("{\"l\":[\"keep\"]}"), null, new ConcealOptions { MinDigests = 1 });
            return ((List<object?>)p["l"]!).IndexOf("keep");
        }).Distinct().Count();
        Assert.Equal(2, positions);

        var (plain, none) = SelectiveDisclosure.Conceal(claims, null);
        Assert.Empty(none);
        Assert.Equal(json, Text(plain));
        Assert.Equal("{}", Text(SelectiveDisclosure.Conceal(null, null).Payload));
    }

    [Fact] // JO-137..JO-142
    public void ConcealRejects()
    {
        var claims = Obj("{\"a\":{\"b\":1},\"l\":[1]}");
        void Rejects(Dictionary<string, object?> c, IReadOnlyList<IReadOnlyList<object?>>? paths, ConcealOptions? o = null) =>
            Throws(JoseError.InvalidArgument, () => SelectiveDisclosure.Conceal(c, paths, o));
        foreach (var reserved in new[] { "_sd", "...", "_sd_alg" })
            Rejects(Obj($"{{\"a\":[{{\"{reserved}\":1}}]}}"), null);
        Rejects(claims, null, new ConcealOptions { MinDigests = 1001 });
        Rejects(claims, null, new ConcealOptions { MinDigests = -1 });
        var many = Obj("{\"l\":[" + string.Join(",", Enumerable.Repeat("{}", 20)) + "]}");
        Rejects(many, null, new ConcealOptions { MinDigests = 1000 });
        Rejects(claims, Enumerable.Range(0, 1001).Select(_ => P("a")).ToList());
        Rejects(claims, new[] { P("a", "b"), P("a", "_sd") });
        Rejects(claims, new[] { P("zzz") });
        Rejects(claims, new[] { P("a"), P("a") });
        Rejects(claims, new[] { P() });
        Rejects(claims, new[] { P("l", -1) });
        Rejects(claims, new[] { P("l", 0.0) });
        Rejects(claims, new[] { P("l", 0L) });
        Rejects(claims, new[] { P("l", null) });
        Rejects(claims, new[] { P("l", 1) });
        Assert.Equal("[\"a\",0]", SelectiveDisclosure.FormatPath(P("a", 0)));
    }

    [Fact] // JO-146
    public void RfcKeyBinding()
    {
        var presentation = (string)Examples().Single(e => (string)e["source"]! == "RFC 9901 Section 5.2")["presentation"]!;
        var cut = presentation.LastIndexOf('~') + 1;
        const string sdHash = "0_Af-2B-EhLWX5ydh_w2xzwmO6iM66B_2QCEanI4fUY";
        Assert.Equal(sdHash, KeyBinding.SdHash(presentation[..cut]));
        var cnf = (Dictionary<string, object?>)PayloadOf(SelectiveDisclosure.Split(presentation).IssuerJwt)["cnf"]!;
        KeyBinding.Verify(presentation[cut..], Jwk.ToPublicKey((Dictionary<string, object?>)cnf["jwk"]!), new KbVerifyParams
        {
            Audience = "https://verifier.example.org",
            Nonce = "1234567890",
            SdHash = sdHash,
            Now = DateTimeOffset.FromUnixTimeSeconds(1748537244),
            MaxAge = TimeSpan.FromMinutes(5),
        });
    }

    [Theory] // interop: SD-JWT+KB concealed and signed by Go
    [InlineData(EcKeys.P256, "ES256")]
    [InlineData(EcKeys.Secp256k1, "ES256K")]
    public void GoSdJwtVerifies(string curve, string alg)
    {
        var vector = GoVectorTests.Load().GetProperty("vectors").GetProperty(alg);
        var presentation = vector.GetProperty("sdjwt").GetString()!;
        var k = Fixed(curve);
        var (jwt, disclosures, kb) = SelectiveDisclosure.Split(presentation);
        var payload = JoseJson.DecodeObject(Jws.Verify(jwt, k.Pub).Payload);
        var claims = SelectiveDisclosure.Recreate(payload, disclosures).Claims;
        Assert.Equal(vector.GetProperty("claims").GetString(), Text(claims));
        var got = KeyBinding.Verify(kb, k.Pub, new KbVerifyParams
        {
            Audience = "https://verifier.example",
            Nonce = "n-1",
            SdHash = KeyBinding.SdHash(presentation[..(presentation.LastIndexOf('~') + 1)]),
            Now = DateTimeOffset.FromUnixTimeSeconds(1748537250),
            MaxAge = TimeSpan.FromMinutes(1),
        });
        Assert.Equal(new JsonNumber("1748537244"), got["iat"]);
    }

    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1748537244);

    private static KbVerifyParams Params => new()
    {
        Audience = "https://verifier.example",
        Nonce = "n",
        SdHash = "h",
        Now = Now,
        MaxAge = TimeSpan.FromSeconds(60),
    };

    private static KbClaims Claims => new() { Audience = "https://verifier.example", Nonce = "n", SdHash = "h", IssuedAt = Now };

    [Theory] // JO-147
    [InlineData(EcKeys.P256)]
    [InlineData(EcKeys.Secp256k1)]
    public async Task KbRoundTrip(string curve)
    {
        var k = New(curve);
        var extra = new Dictionary<string, object?> { ["transaction_data_hashes"] = new List<object?> { "abc" } };
        var kb = await KeyBinding.CreateAsync(k.Signer, k.Pub, Claims with { IssuedAt = Now.AddMilliseconds(900), Extra = extra });
        var claims = KeyBinding.Verify(kb, k.Pub, Params);
        Assert.Equal("{\"aud\":\"https://verifier.example\",\"iat\":1748537244,\"nonce\":\"n\",\"sd_hash\":\"h\",\"transaction_data_hashes\":[\"abc\"]}", Text(claims));
        Assert.Equal("{\"alg\":\"" + k.Signer.Alg + "\",\"typ\":\"kb+jwt\"}", System.Text.Encoding.UTF8.GetString(JoseJson.DecodeSegment(kb.Split('.')[0])));
        Assert.Single(extra);
    }

    [Fact] // JO-148, JO-149
    public async Task KbCreateRejects()
    {
        var k = New(EcKeys.P256);
        foreach (var name in new[] { "iat", "aud", "nonce", "sd_hash" })
            await ThrowsAsync(JoseError.InvalidArgument, () => KeyBinding.CreateAsync(k.Signer, k.Pub, Claims with { Extra = new Dictionary<string, object?> { [name] = 1 } }));
        foreach (var c in new[] { Claims with { Audience = "" }, Claims with { Nonce = "" }, Claims with { SdHash = "" }, Claims with { IssuedAt = default } })
            await ThrowsAsync(JoseError.InvalidArgument, () => KeyBinding.CreateAsync(k.Signer, k.Pub, c));
        await ThrowsAsync(JoseError.InvalidArgument, () => KeyBinding.CreateAsync(null!, k.Pub, Claims));
        await ThrowsAsync(JoseError.InvalidArgument, () => KeyBinding.CreateAsync(k.Signer, null!, Claims));
        await ThrowsAsync(JoseError.SelfCheck, () => KeyBinding.CreateAsync(New(EcKeys.P256).Signer, k.Pub, Claims));
    }

    [Fact] // JO-150..JO-158
    public async Task KbRejects()
    {
        var k = New(EcKeys.P256);
        Task<string> Kb(Pair key, string payload, string typ = "kb+jwt") =>
            Jws.SignAsync(key.Signer, key.Pub, new Dictionary<string, object?> { ["typ"] = typ }, Utf8(payload));
        string Body(long iat = 1748537244, string aud = "\"https://verifier.example\"", string nonce = "\"n\"", string hash = "\"h\"", string more = "") =>
            $"{{\"iat\":{iat},\"aud\":{aud},\"nonce\":{nonce},\"sd_hash\":{hash}{more}}}";
        async Task Rejects(JoseError want, string payload, string typ = "kb+jwt", KbVerifyParams? p = null, Pair? signer = null)
        {
            var kb = await Kb(signer ?? k, payload, typ);
            var e = Throws(want, () => KeyBinding.Verify(kb, k.Pub, p ?? Params));
            if (want != JoseError.KbInvalid) Assert.False(e.Is(JoseError.KbInvalid));
        }
        var skewed = Params with { ClockSkew = TimeSpan.FromSeconds(5) };

        await Rejects(JoseError.KbInvalid, Body(), signer: New(EcKeys.P256));
        await Rejects(JoseError.KbInvalid, Body(), typ: "jwt");
        // Bounds inclusive.
        KeyBinding.Verify(await Kb(k, Body(1748537244 - 65)), k.Pub, skewed);
        KeyBinding.Verify(await Kb(k, Body(1748537244 + 5)), k.Pub, skewed);
        await Rejects(JoseError.KbInvalid, Body(1748537244 - 66), p: skewed);
        await Rejects(JoseError.KbInvalid, Body(1748537244 + 6), p: skewed);
        await Rejects(JoseError.KbInvalid, Body(1748537245));
        KeyBinding.Verify(await Kb(k, Body()), k.Pub, Params with { MaxAge = TimeSpan.MaxValue, ClockSkew = TimeSpan.MaxValue });

        await Rejects(JoseError.KbAudience, Body(aud: "\"other\""));
        await Rejects(JoseError.KbNonce, Body(nonce: "\"other\""));
        await Rejects(JoseError.KbSdHash, Body(hash: "\"other\""));
        await Rejects(JoseError.KbInvalid, Body(aud: "[\"https://verifier.example\"]"));
        await Rejects(JoseError.KbInvalid, Body(nonce: "5"));
        foreach (var name in new[] { "iat", "aud", "nonce", "sd_hash" })
        {
            var c = Obj(Body());
            c.Remove(name);
            await Rejects(JoseError.KbInvalid, Text(c));
        }
        await Rejects(JoseError.KbInvalid, Body(more: ",\"exp\":1748537239"), p: skewed);
        KeyBinding.Verify(await Kb(k, Body(more: ",\"exp\":1748537240")), k.Pub, skewed);
        await Rejects(JoseError.KbInvalid, Body(more: ",\"nbf\":1748537250"), p: skewed);
        await Rejects(JoseError.KbInvalid, "[]");
        await Rejects(JoseError.KbInvalid, "{\"iat\":\"1\"}");
        var kbOk = await Kb(k, Body());
        var e2 = Throws(JoseError.KbInvalid, () => KeyBinding.Verify(kbOk, k.Pub, Params with { AllowedAlgs = new[] { "ES256K" } }));
        Assert.True(e2.Is(JoseError.AlgNotAllowed));
        e2 = Throws(JoseError.KbInvalid, () => KeyBinding.Verify("garbage", k.Pub, Params));
        Assert.True(e2.Is(JoseError.Malformed));
    }

    [Fact] // JO-159, JO-160, JO-161
    public void KbCallerFaults()
    {
        var k = New(EcKeys.P256);
        var e = Throws(JoseError.UnsupportedAlg, () => KeyBinding.Verify("x", k.Pub, Params with { AllowedAlgs = new[] { "none" } }));
        Assert.False(e.Is(JoseError.KbInvalid));
        foreach (var p in new[] { Params with { MaxAge = default }, Params with { Nonce = "" }, Params with { Audience = "" }, Params with { SdHash = "" }, Params with { ClockSkew = TimeSpan.FromTicks(-1) } })
            Throws(JoseError.InvalidArgument, () => KeyBinding.Verify("x", k.Pub, p));
        Throws(JoseError.InvalidArgument, () => KeyBinding.Verify("x", null!, Params));
        Throws(JoseError.UnsupportedKey, () => KeyBinding.Verify("garbage", P384(), Params));
        Throws(JoseError.UnsupportedKey, () => KeyBinding.Verify("garbage", Ed25519(), Params));
        Throws(JoseError.BadKey, () => KeyBinding.Verify("garbage", OffCurve(), Params));
    }
}
