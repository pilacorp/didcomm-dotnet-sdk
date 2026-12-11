using System.Net;
using System.Security.Cryptography;
using System.Text;
using Pila.CredentialSdk.DidComm.Credential.DigitalCredential;
using Pila.CredentialSdk.DidComm.Credential.Jose;
using Xunit;
using static Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential.Shared;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential;

public class TypeMetadataTests
{
    private const string Vct42 = "https://betelgeuse.example.com/education_credential/v42";
    // Of testdata/figure30.json, computed with openssl (as Go's test).
    private const string Fig30Sha256 = "sha256-0NNETsymXj4lLpt500run69TjKZK3Auh+Nzyo62cFy4=";
    private const string Fig30Sha384 = "sha384-K6vzl4qlxvRC/WWssfa6CkEXTI9ZS7ABZXTqlcdJAKeoMQNGzbQz7pSFgHBIeusj";
    private const string Fig30Sha512 =
        "sha512-jkygk2dpt/Sw5MmrAZ7ekuWdfXspiSw1iMwIQ+KwrGrK6wFH1BZKCH2Aq4f5V+SbN77oj0vPbXN8q0OaIz0bcQ==";
    private const string EmptySha256 = "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";

    private static byte[] Bytes(string s) => Encoding.UTF8.GetBytes(s);

    private static Task<TypeMetadata> Load(TypeMetadataRef reference, params string[] documents) =>
        TypeMetadata.LoadAsync(TypeMetadataResolvers.Static(documents.Select(Bytes).ToArray()), reference);

    private static async Task Fails(TypeMetadataError kind, string root, params string[] others)
    {
        var e = await Assert.ThrowsAsync<TypeMetadataException>(() => Load(new TypeMetadataRef("a"), [root, .. others]));
        Assert.True(kind == e.Kind, e.Message + " for " + (root.Length > 200 ? root[..200] : root));
    }

    private static string Doc(string members, string vct = "a") => $"{{\"vct\":\"{vct}\"{(members == "" ? "" : ",")}{members}}}";

    [Fact] // DC-296, DC-151, DC-336, DC-037, DC-326
    public async Task Figure30()
    {
        var doc = Fixtures.Figure30;
        var m = await TypeMetadata.LoadAsync(TypeMetadataResolvers.Static(doc), new TypeMetadataRef(Vct42, Fig30Sha256));
        var claims = m.Claims;
        Assert.Equal(7, claims.Count);
        Assert.Equal(["degrees", null], claims[4].Path);
        Assert.Equal(("always", false), (claims[4].Sd, claims[4].Mandatory));
        Assert.Equal(("always", true, "Name"), (claims[0].Sd, claims[0].Mandatory, claims[0].Display![1].Label));
        Assert.Equal("address_street_address", claims[2].SvgId);
        var display = m.Display!;
        Assert.Equal((2, "de-DE"), (display.Count, display[1].Locale));
        Assert.Equal("#12107c", display[0].Rendering!.Simple!.BackgroundColor);
        Assert.Equal("landscape", display[0].Rendering!.SvgTemplates![0].Properties!.Orientation);
        Assert.Equal(doc, Assert.Single(m.Documents));
        Assert.Equal(Fig30Sha256, EncodedTypeMetadata.Parse(doc).Integrity);
        Assert.Equal(Fig30Sha256, TypeMetadataIntegrity.Create(doc));

        var payload = Obj(Fixtures.Figure29);
        var disclose = new List<IReadOnlyList<object?>> { P("name"), P("address"), P("address", "street_address") };
        for (var i = 0; i < 3; i++) disclose.AddRange([P("degrees", i), P("degrees", i, "date_awarded")]);
        m.ValidateIssuance(payload, disclose);
        var e = Assert.Throws<TypeMetadataException>(() => m.ValidateIssuance(payload, [.. disclose, P("degrees", 1, "field_of_study")]));
        Assert.Equal(TypeMetadataError.Violated, e.Kind);

        // Issue with the metadata, then verify as the holder and as a verifier.
        payload.Remove("vct");
        payload["vct#integrity"] = Fig30Sha256;
        var request = new IssueRequest
        {
            Issuer = Iss, Vct = Vct42, Claims = payload, Disclose = disclose, TypeMetadata = m, MinDigests = 5,
        };
        var credential = await Issue(request);
        var signed = Payload(credential);
        // No decoy in an array: its elements are counted as issued.
        Assert.Equal(3, ((List<object?>)signed["degrees"]!).Count);
        Assert.Equal(5, ((List<object?>)signed["_sd"]!).Count);
        foreach (var holder in new[] { true, false })
        {
            var r = await Verify(credential.Serialize(), new VerifyOptions
            {
                Now = Now, TypeMetadata = TypeMetadataResolvers.Static(doc), AllDisclosures = holder,
            });
            Assert.Equal((7, 2), (r.TypeMetadata!.Claims.Count, r.TypeMetadata.Display!.Count));
        }
    }

    [Fact] // DC-035, DC-036, DC-019
    public async Task IssuanceChecks()
    {
        var m = await Load(new TypeMetadataRef(Vct), Doc("""
            "claims":[{"path":["given"],"mandatory":true},{"path":["secret"],"sd":"always"}]
            """, Vct));
        IssueRequest With(string claims, params object?[][] disclose) => Request(Obj(claims), disclose.Length == 0 ? null : disclose) with { TypeMetadata = m };
        DcCredential.Validate(With("""{"given":"a","secret":1}""", P("secret")));
        foreach (var request in new[] { With("{}"), With("""{"given":"a","secret":1}""") })
        {
            var e = Assert.Throws<JoseException>(() => DcCredential.Validate(request));
            Assert.Equal(JoseError.InvalidArgument, e.Code);
            Assert.Equal(TypeMetadataError.Violated, Assert.IsType<TypeMetadataException>(e.InnerException).Kind);
        }
        var other = await Load(new TypeMetadataRef("urn:other"), Doc("", "urn:other"));
        foreach (var request in new[]
        {
            With("""{"given":"a"}""") with { TypeMetadata = other },
            With($$"""{"given":"a","vct#integrity":"{{EmptySha256}}"}"""),
            With("""{"given":"a","vct#integrity":""}"""),
        })
        {
            var e = Assert.Throws<JoseException>(() => DcCredential.Validate(request));
            Assert.Equal(JoseError.InvalidArgument, e.Code);
            Assert.Null(e.InnerException);
        }
        DcCredential.Validate(With($$"""{"given":"a","vct#integrity":"{{TypeMetadataIntegrity.Create(m.Documents[0])}}"}"""));
    }

    [Fact] // DC-297..302, DC-321
    public async Task Chain()
    {
        var reference = new TypeMetadataRef(Vct42, EmptySha256);
        foreach (var integrity in new[] { EmptySha256, "md5-AAAA" })
        {
            var e = await Assert.ThrowsAsync<TypeMetadataException>(() =>
                TypeMetadata.LoadAsync(TypeMetadataResolvers.Static(Fixtures.Figure30), reference with { Integrity = integrity }));
            Assert.Equal(TypeMetadataError.Invalid, e.Kind);
        }
        await Fails(TypeMetadataError.Cycle, Doc("\"extends\":\"b\""), Doc("\"extends\":\"a\"", "b"));
        await Fails(TypeMetadataError.Cycle, Doc("\"extends\":\"a\""));
        string[] Links(int n) => Enumerable.Range(1, n - 1).Select(i => Doc(i == n - 1 ? "" : $"\"extends\":\"t{i + 1}\"", $"t{i}")).ToArray();
        Assert.Equal(8, (await Load(new TypeMetadataRef("a"), [Doc("\"extends\":\"t1\""), .. Links(8)])).Chain.Count);
        await Fails(TypeMetadataError.Invalid, Doc("\"extends\":\"t1\""), Links(9));
        await Fails(TypeMetadataError.Invalid, Doc("\"extends\":\"gone\""));
        var missing = await Assert.ThrowsAsync<TypeMetadataException>(() => Load(new TypeMetadataRef("gone"), Doc("")));
        Assert.Equal(TypeMetadataError.NotFound, missing.Kind);
        var mismatch = await Assert.ThrowsAsync<TypeMetadataException>(() =>
            TypeMetadata.LoadAsync(new Answering(_ => Bytes(Doc("", "b"))), new TypeMetadataRef("a")));
        Assert.Equal(TypeMetadataError.Invalid, mismatch.Kind);
        await Assert.ThrowsAsync<JoseException>(() => TypeMetadata.LoadAsync(null!, new TypeMetadataRef("a")));
        await Assert.ThrowsAsync<JoseException>(() => Load(new TypeMetadataRef(""), Doc("")));
    }

    [Theory] // DC-303, DC-310
    [InlineData("""{"path":["x"],"sd":"always"}""", """{"path":["x"],"sd":"never"}""")]
    [InlineData("""{"path":["x"],"sd":"always"}""", """{"path":["x"],"sd":"allowed"}""")]
    [InlineData("""{"path":["x"],"sd":"never"}""", """{"path":["x"],"sd":"always"}""")]
    [InlineData("""{"path":["x"],"mandatory":true}""", """{"path":["x"],"mandatory":false}""")]
    [InlineData("""{"path":["x"],"svg_id":"i"}""", """{"path":["y"],"svg_id":"i"}""")]
    [InlineData("""{"path":["x"]},{"path":["y"]}""", """{"path":["z"],"svg_id":"i"},{"path":["w"],"svg_id":"i"}""")]
    [InlineData("""{"path":["x"]}""", """{"path":["x"],"svg_id":"i"},{"path":["x"],"svg_id":"i"}""")]
    public Task ChildCannot(string parent, string child) => Fails(TypeMetadataError.Claims,
        Doc($"\"extends\":\"b\",\"claims\":[{child}]"), Doc($"\"claims\":[{parent}]", "b"));

    [Fact] // DC-316, DC-317
    public async Task Merge()
    {
        var parent = Doc("""
            "name":"parent","display":[{"locale":"en","name":"p1"},{"locale":"de","name":"p2"}],
            "claims":[{"path":["x"],"sd":"allowed","display":[{"locale":"en","label":"X"}],"svg_id":"x"},{"path":["list",1.0]},{"path":["y"],"mandatory":false}]
            """, "b");
        var child = Doc("""
            "extends":"b","display":[{"locale":"fr","name":"c"}],
            "claims":[{"path":["x"],"sd":"never","mandatory":true},{"path":["list",1e0],"mandatory":true},{"path":["y"],"mandatory":true},{"path":["z"]}]
            """);
        var m = await Load(new TypeMetadataRef("a"), child, parent);
        Assert.Equal("", m.Name);
        Assert.Equal(["a", "b"], m.Chain);
        Assert.Equal("c", Assert.Single(m.Display!).Name);
        Assert.Equal(4, m.Claims.Count);
        var x = m.Claims[0];
        Assert.Equal(("never", true, "x", "X"), (x.Sd, x.Mandatory, x.SvgId, x.Display![0].Label));
        Assert.Equal(["list", 1], m.Claims[1].Path);
        Assert.True(m.Claims[1].Mandatory);
        Assert.Equal(("allowed", false), (m.Claims[3].Sd, m.Claims[3].Mandatory));
        // Accessors give copies.
        ((List<object?>)m.Claims[0].Path)[0] = "changed";
        m.Documents[0][0] = 0;
        Assert.Equal("x", m.Claims[0].Path[0]);
        Assert.Equal((byte)'{', m.Documents[0][0]);
    }

    // Go typemeta keeps the 64-bit index (format.go readClaim, load.go pathKey): two indexes past int.MaxValue are two
    // claims. Run through Go main (typemeta.Load of the same documents): the first load fails, the second gives these
    // five claims, and 9223372036854775808 is refused.
    [Fact] // review 4853930761
    public async Task PathIndexKeepsItsFull64Bits()
    {
        // The reviewer's case: different paths, not one clamped path with an inherited sd to change.
        Assert.Equal(2, (await Load(new TypeMetadataRef("a"), Doc("""
            "extends":"b","claims":[{"path":["a",2147483647],"sd":"always"}]
            """), Doc("""
            "claims":[{"path":["a",3000000000],"sd":"never"}]
            """, "b"))).Claims.Count);
        await Fails(TypeMetadataError.Claims, Doc("""
            "extends":"b","claims":[{"path":["a",3000000000],"sd":"always"}]
            """), Doc("""
            "claims":[{"path":["a",3000000000],"sd":"never"}]
            """, "b"));
        var m = await Load(new TypeMetadataRef("a"), Doc("""
            "extends":"b","claims":[{"path":["a",2147483647],"sd":"always"},{"path":["a",3000000000],"sd":"always"},{"path":["a",9223372036854775807]}]
            """), Doc("""
            "claims":[{"path":["a",3000000001],"sd":"never"},{"path":["a",2147483648],"sd":"never"},{"path":["a",3000000000e0],"mandatory":false}]
            """, "b"));
        Assert.Equal(5, m.Claims.Count);
        // The order and sd Go prints for the same documents.
        Assert.Equal([["a", 3000000001L], ["a", 2147483648L], ["a", 3000000000L], ["a", 2147483647], ["a", long.MaxValue]],
            m.Claims.Select(c => c.Path.ToList()).ToList());
        Assert.Equal(["never", "never", "always", "always", "allowed"], m.Claims.Select(c => c.Sd));
        await Fails(TypeMetadataError.Claims, Doc("\"claims\":[{\"path\":[\"a\",9223372036854775808]}]"));
    }

    private static string Display(string rendering) => $"\"display\":[{{\"locale\":\"en\",\"name\":\"n\",\"rendering\":{rendering}}}]";
    private static string Logo(string uri) => Display($"{{\"simple\":{{\"logo\":{{\"uri\":\"{uri}\"}}}}}}");

    public static TheoryData<string> InvalidDocuments()
    {
        var two = """[{"uri":"https://a.example/1","properties":{"orientation":"portrait"}},{"uri":"https://a.example/2"}]""";
        var data = new TheoryData<string>
        {
            // DC-304, DC-305, DC-307, DC-309, DC-312, DC-313, DC-314
            Display($"{{\"svg_templates\":{two}}}"),
            Logo("http://a.example/l"), Logo("https://é.example/l"), Logo("data:text/plain,a b"), Logo("data:noComma"), Logo("https://u@a.example/"),
            """ "display":[{"locale":"en_US","name":"n"}] """,
            Display("""{"simple":{"background_color":"white"}}"""), Display("""{"simple":{"text_color":"#FFFF"}}"""),
            Display("""{"simple":{"text_color":"rgb(1,2%,3)"}}"""), Display("""{"simple":{"text_color":1}}"""),
            """ "extends":"b","extends#integrity":"" """, """ "extends":"b","extends#integrity":"  " """, """ "extends":"b","extends#integrity":"x" """,
            Display("""{"simple":{"logo":{"uri":"https://a.example/","uri#integrity":"x"}}}"""),
            Display("""{"svg_templates":[{"uri":"https://a.example/","uri#integrity":1}]}"""),
            "\"name\":1", "\"description\":1", "\"extends\":1", "\"extends\":\"\"", "\"display\":{}", "\"display\":[1]",
            "\"display\":[" + string.Join(",", Enumerable.Repeat("""{"locale":"en","name":"n"}""", 101)) + "]",
            """ "display":[{"locale":"en"}] """, Display("1"), Display("""{"simple":1}"""), Display("""{"svg_templates":{}}"""),
            Display("""{"svg_templates":[{"uri":"https://a.example/","properties":{}}]}"""),
            Display("""{"svg_templates":[{"uri":"https://a.example/","properties":{"contrast":"low"}}]}"""),
            Display("""{"svg_templates":[{"uri":"https://a.example/","properties":1}]}"""),
            "\"x\":\"" + new string('a', 256 << 10) + "\"",
        };
        return data;
    }

    [Theory]
    [MemberData(nameof(InvalidDocuments))]
    public Task InvalidDocument(string members) => Fails(TypeMetadataError.Invalid, Doc(members));

    [Theory] // DC-313
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("""{"vct":1}""")]
    [InlineData("""{"vct":"a","vct":"a"}""")]
    public async Task NotADocument(string raw)
    {
        var e = await Assert.ThrowsAsync<TypeMetadataException>(() => TypeMetadata.LoadAsync(new Answering(_ => Bytes(raw)), new TypeMetadataRef("a")));
        Assert.Equal(TypeMetadataError.Invalid, e.Kind);
    }

    [Theory] // DC-306, DC-308, DC-309, DC-318
    [InlineData("""{"simple":{"logo":{"uri":"data:image/svg+xml,%3Csvg%3E"}}}""")]
    [InlineData("""{"simple":{"background_color":"#FFF","text_color":"rgb(18, 16, 124)"}}""")]
    [InlineData("""{"simple":{"text_color":"RGB(10%,0%,.5%)"}}""")]
    [InlineData("""{"other_method":1,"simple":{"unknown":true}}""")]
    public async Task ValidRendering(string rendering)
    {
        var doc = Doc(Display(rendering).Replace(".5%", "0.5%") + ",\"unknown\":[1]").Replace(".5%", "0.5%");
        var m = await Load(new TypeMetadataRef("a"), doc);
        Assert.Equal(Bytes(doc), m.Documents[0]);
        Assert.Equal(Bytes(doc), EncodedTypeMetadata.Parse(Bytes(doc)).Bytes);
    }

    [Fact] // DC-307, DC-308
    public async Task Locales()
    {
        foreach (var locale in new[] { "en-US", "de-DE-1996", "x-private", "i-klingon", "zh-Hant-HK", "en-a-bbb-x-a" })
            await Load(new TypeMetadataRef("a"), Doc($"\"display\":[{{\"locale\":\"{locale}\",\"name\":\"n\"}}]"));
        foreach (var locale in new[] { "en_US", "", "e", "en-", "x", "en-a", "toolongsubtag" })
            await Fails(TypeMetadataError.Invalid, Doc($"\"display\":[{{\"locale\":\"{locale}\",\"name\":\"n\"}}]"));
        await Fails(TypeMetadataError.Claims, Doc("""
            "claims":[{"path":["x"],"display":[{"locale":"en_US","label":"l"}]}]
            """));
    }

    [Theory] // DC-311, DC-315
    [InlineData("null")]
    [InlineData("{}")]
    [InlineData("[1]")]
    [InlineData("[{}]")]
    [InlineData("""[{"path":[]}]""")]
    [InlineData("""[{"path":"x"}]""")]
    [InlineData("""[{"path":[true]}]""")]
    [InlineData("""[{"path":[-1]}]""")]
    [InlineData("""[{"path":[1.5]}]""")]
    [InlineData("""[{"path":[1e400]}]""")]
    [InlineData("""[{"path":["x"],"sd":"sometimes"}]""")]
    [InlineData("""[{"path":["x"],"mandatory":1}]""")]
    [InlineData("""[{"path":["x"],"svg_id":"1a"}]""")]
    [InlineData("""[{"path":["x"],"svg_id":"a-b"}]""")]
    [InlineData("""[{"path":["x"],"svg_id":""}]""")]
    [InlineData("""[{"path":["x"],"display":{}}]""")]
    [InlineData("""[{"path":["x"],"display":[1]}]""")]
    [InlineData("""[{"path":["x"],"display":[{"locale":"en"}]}]""")]
    [InlineData("""[{"path":["x"],"display":[{"locale":"en","label":"l","description":1}]}]""")]
    public Task BadClaimMetadata(string claims) => Fails(TypeMetadataError.Claims, Doc("\"claims\":" + claims));

    [Fact] // DC-311, DC-315
    public async Task ClaimLimitsAndPhaseOrder()
    {
        await Fails(TypeMetadataError.Claims, Doc("\"claims\":[{\"path\":[" + string.Join(",", Enumerable.Repeat("\"a\"", 65)) + "]}]"));
        await Fails(TypeMetadataError.Claims, Doc("\"claims\":[" + string.Join(",", Enumerable.Repeat("""{"path":["a"]}""", 1001)) + "]"));
        // Every document is fetched before any claims are read.
        await Fails(TypeMetadataError.Invalid, Doc("\"extends\":\"gone\",\"claims\":null"));
    }

    [Fact] // DC-319, DC-320: Encode writes the bytes Go's json.Marshal writes
    public void EncodeMatchesGo()
    {
        var document = new TypeMetadataDocument
        {
            Vct = "urn:example:pid", Name = "PID <&>", Description = "d",
            Display =
            [
                new TypeDisplay
                {
                    Locale = "en-US", Name = "n",
                    Rendering = new TypeRendering
                    {
                        Simple = new SimpleRendering { Logo = new TypeImage { Uri = "https://a.example/l.png", AltText = "alt" }, BackgroundColor = "#FFF" },
                        SvgTemplates = [new SvgTemplate { Uri = "https://a.example/t.svg", Properties = new SvgProperties { Orientation = "portrait" } }],
                    },
                },
            ],
            Claims =
            [
                new ClaimMetadata
                {
                    Path = ["given_name"], Mandatory = true, Sd = "always", SvgId = "given",
                    Display = [new ClaimDisplay { Locale = "de", Label = "Vorname é " }],
                },
                new ClaimMetadata { Path = ["nationalities", null], Sd = "allowed" },
                new ClaimMetadata { Path = ["nationalities", 0] },
            ],
        };
        var encoded = document.Encode();
        Assert.Equal(Fixtures.GoMetadata, Encoding.UTF8.GetString(encoded.Bytes));
        Assert.Equal(Fixtures.GoIntegrity, encoded.Integrity);
        Assert.Equal("urn:example:pid", encoded.Vct);

        void Refused(TypeMetadataError kind, TypeMetadataDocument d) => Assert.Equal(kind, Assert.Throws<TypeMetadataException>(() => d.Encode()).Kind);
        Refused(TypeMetadataError.Claims, new TypeMetadataDocument
        {
            Vct = "a", Claims = [new ClaimMetadata { Path = ["x"], SvgId = "i" }, new ClaimMetadata { Path = ["y"], SvgId = "i" }],
        });
        Refused(TypeMetadataError.Invalid, new TypeMetadataDocument());
        Refused(TypeMetadataError.Invalid, new TypeMetadataDocument { Vct = "a", ExtendsIntegrity = EmptySha256 });
    }

    [Fact] // DC-322..326
    public void Integrity()
    {
        var doc = Fixtures.Figure30;
        void Ok(string v) => TypeMetadataIntegrity.Check(doc, v);
        void Bad(string v) => Assert.Equal(TypeMetadataError.Invalid, Assert.Throws<TypeMetadataException>(() => Ok(v)).Kind);
        Ok(Fig30Sha256);
        Ok(Fig30Sha384);
        Ok(Fig30Sha512);
        Ok("SHA256" + Fig30Sha256[6..]);
        Ok(Fig30Sha256 + "?opt=1");
        Ok($" {EmptySha256}\t{Fig30Sha256}\n");
        Ok($"{Fig30Sha512} {EmptySha256}"); // the weaker one does not count
        Bad($"{Fig30Sha256} sha512-{Convert.ToBase64String(SHA512.HashData([]))}");
        Bad($"sha512-A {Fig30Sha256}"); // a strong digest that does not decode still outranks
        Bad("sha256-AB"); // non-zero trailing bits decode, and do not match
        foreach (var v in new[]
        {
            "", "   ", "md5-AAAA", Fig30Sha256 + " md5-AAAA", Fig30Sha256.Replace('+', '-').Replace('/', '_'),
            Fig30Sha256 + " sha256-é", Fig30Sha256 + "?a\u007f", "sha256-", "sha256-===", "sha256",
        })
        {
            Bad(v);
        }
        Assert.Equal("sha256-" + Convert.ToBase64String(SHA256.HashData([1])), TypeMetadataIntegrity.Create([1]));
    }

    // ---- claim validation -------------------------------------------------------

    private static async Task<TypeMetadata> Claims(string claims) => await Load(new TypeMetadataRef("a"), Doc("\"claims\":[" + claims + "]"));

    private static ClaimNode Issued(string payload, params string[] disclosures) =>
        SelectiveDisclosure.Recreate(Obj(payload), disclosures).Issued;

    [Theory] // DC-327..334; payload uses D(name) for a disclosed digest and H for a hidden one
    [InlineData("""{"path":["a"],"sd":"always"}""", """{"a":1}""", false, false)]
    [InlineData("""{"path":["a"],"sd":"never"}""", """{"_sd":["D(a)"]}""", false, false)]
    [InlineData("""{"path":["a"],"mandatory":true}""", "{}", false, false)]
    [InlineData("""{"path":["a"],"mandatory":true}""", """{"_sd":["H"]}""", false, true)]
    [InlineData("""{"path":["a"],"mandatory":true}""", """{"_sd":["H"]}""", true, false)]
    [InlineData("""{"path":["a","b"]}""", """{"a":1}""", false, false)]
    [InlineData("""{"path":["a",null]}""", """{"a":{}}""", false, false)]
    [InlineData("""{"path":["a",0]}""", """{"a":"x"}""", false, false)]
    [InlineData("""{"path":["a",1],"mandatory":true}""", """{"a":[{"...":"H"},2]}""", false, true)]
    [InlineData("""{"path":["a",2],"mandatory":true}""", """{"a":[{"...":"H"},2]}""", false, false)]
    [InlineData("""{"path":["a",0],"sd":"always"}""", """{"a":[{"...":"H"}]}""", false, true)]
    [InlineData("""{"path":["a",0],"sd":"never"}""", """{"a":[{"...":"H"}]}""", false, false)]
    [InlineData("""{"path":["a",1],"mandatory":true}""", """{"a":[{"...":"H"},2]}""", true, false)]
    [InlineData("""{"path":["a",null,"k"],"mandatory":true}""", """{"a":[{"k":1},{}]}""", false, false)]
    [InlineData("""{"path":["a",null,"k"],"mandatory":true}""", """{"a":[]}""", false, true)]
    [InlineData("""{"path":["a",null,"k"],"mandatory":true}""", """{"a":[{"k":1},{"...":"H"}]}""", false, true)]
    public async Task ValidateClaims(string claim, string payload, bool all, bool ok)
    {
        var disclosure = B64("""["s","a",1]""");
        var disclosed = payload.Contains("D(a)");
        var json = payload.Replace("D(a)", Digest(disclosure)).Replace("\"H\"", $"\"{Digest("hidden")}\"");
        var m = await Claims(claim);
        var node = Issued(json, disclosed ? [disclosure] : []);
        if (ok) m.ValidateClaims(node, all);
        else Assert.Equal(TypeMetadataError.Violated, Assert.Throws<TypeMetadataException>(() => m.ValidateClaims(node, all)).Kind);
    }

    [Fact] // DC-335, DC-337
    public async Task ValidateArgumentsAndBudget()
    {
        var m = await Claims("""{"path":["a",null]}""");
        Assert.Throws<JoseException>(() => m.ValidateClaims(null!));
        Assert.Throws<JoseException>(() => m.ValidateIssuance(null!, null));
        Assert.Throws<JoseException>(() => m.ValidateIssuance(Obj("{}"), [P("x")]));
        Assert.Throws<JoseException>(() => m.ValidateIssuance(Obj("{}"), [P()]));
        var big = await Claims(string.Join(",", Enumerable.Repeat("""{"path":["a",null]}""", 1000)));
        var node = Issued("{\"a\":[" + string.Join(",", Enumerable.Repeat("1", 1100)) + "]}");
        Assert.Equal(TypeMetadataError.Claims, Assert.Throws<TypeMetadataException>(() => big.ValidateClaims(node)).Kind);
    }

    // ---- resolvers --------------------------------------------------------------

    private sealed class Answering(Func<TypeMetadataRef, byte[]> answer) : ITypeMetadataResolver
    {
        public int Calls;

        public Task<byte[]> GetMetadataAsync(TypeMetadataRef reference, CancellationToken cancellationToken = default)
        {
            Calls++;
            return Task.FromResult(answer(reference));
        }
    }

    [Fact] // DC-346, DC-347
    public async Task StaticAndChain()
    {
        foreach (var documents in new byte[][][] { [], [Bytes("{}")], [Bytes("""{"vct":""}""")], [Bytes("""{"vct":1}""")], [Bytes("x")], [Bytes(Doc("")), Bytes(Doc(""))] })
            Assert.Equal(JoseError.InvalidArgument, Assert.Throws<JoseException>(() => TypeMetadataResolvers.Static(documents)).Code);
        var found = new Answering(_ => [1]);
        var notFound = new Answering(_ => throw new TypeMetadataException(TypeMetadataError.NotFound, "x"));
        var reference = new TypeMetadataRef("a");
        Assert.Equal([1], await TypeMetadataResolvers.Chain(notFound, found).GetMetadataAsync(reference));
        var down = new Answering(_ => throw new IOException("down"));
        found.Calls = 0;
        await Assert.ThrowsAsync<IOException>(() => TypeMetadataResolvers.Chain(down, found).GetMetadataAsync(reference));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => TypeMetadataResolvers.Chain(found).GetMetadataAsync(reference, new CancellationToken(true)));
        Assert.Equal(0, found.Calls);
        var e = await Assert.ThrowsAsync<TypeMetadataException>(() => TypeMetadataResolvers.Chain(notFound).GetMetadataAsync(reference));
        Assert.Equal(TypeMetadataError.NotFound, e.Kind);
        Assert.Throws<JoseException>(() => TypeMetadataResolvers.Chain());
        Assert.Throws<JoseException>(() => TypeMetadataResolvers.Chain(null!, found));
    }

    private const string Url1 = "https://types.example/a";

    private static HttpTypeMetadataResolver Http(Stub stub, HttpTypeMetadataResolverOptions? options = null) =>
        new((options ?? new HttpTypeMetadataResolverOptions()) with { HttpClient = stub.Client });

    private static Stub Serving(string body = "{}", params (string, string)[] headers) => new(_ => Response(body, "application/json", HttpStatusCode.OK, headers));

    [Theory] // DC-338
    [InlineData("urn:example:pid")]
    [InlineData("http://types.example/a")]
    [InlineData("https://untrusted.example/a")]
    [InlineData("https://types.example/a#f")]
    [InlineData("https://types.example/a b")]
    [InlineData("https://u@types.example/a")]
    public async Task NotFoundWithoutRequest(string vct)
    {
        var stub = Serving();
        var resolver = Http(stub, new() { TrustedPublisherOrigins = ["https://types.example"] });
        var e = await Assert.ThrowsAsync<TypeMetadataException>(() => resolver.GetMetadataAsync(new TypeMetadataRef(vct)));
        Assert.Equal(TypeMetadataError.NotFound, e.Kind);
        Assert.Empty(stub.Requests);
    }

    [Fact] // DC-339, DC-340, DC-341
    public async Task HttpResolver()
    {
        var gone = await Assert.ThrowsAsync<TypeMetadataException>(() =>
            Http(new Stub(_ => Response("", null, HttpStatusCode.NotFound))).GetMetadataAsync(new TypeMetadataRef(Url1)));
        Assert.Equal(TypeMetadataError.NotFound, gone.Kind);
        var down = await Assert.ThrowsAsync<FetchException>(() =>
            Http(new Stub(_ => Response("", null, HttpStatusCode.ServiceUnavailable))).GetMetadataAsync(new TypeMetadataRef(Url1)));
        Assert.Equal(503, down.StatusCode);

        var stub = Serving();
        var resolver = Http(stub);
        var now = Now;
        resolver.Now = () => now;
        var bad = new TypeMetadataRef(Url1, EmptySha256);
        await resolver.GetMetadataAsync(bad);
        await resolver.GetMetadataAsync(bad);
        Assert.Equal(2, stub.Requests.Count); // not cached
        var good = new TypeMetadataRef(Url1, TypeMetadataIntegrity.Create(Bytes("{}")));
        await resolver.GetMetadataAsync(good);
        now = Now.AddYears(5);
        Assert.Equal(Bytes("{}"), await resolver.GetMetadataAsync(good));
        Assert.Equal(3, stub.Requests.Count);
        Assert.Equal("application/json", string.Join(",", stub.Requests[0].Headers.NonValidated["Accept"]));

        var year = Serving("{}", ("Cache-Control", "max-age=31536000"));
        var capped = Http(year);
        capped.Now = () => now;
        var plain = new TypeMetadataRef(Url1);
        now = Now;
        await capped.GetMetadataAsync(plain);
        now = Now.AddSeconds(86399);
        await capped.GetMetadataAsync(plain);
        Assert.Single(year.Requests);
        now = Now.AddSeconds(86400);
        await capped.GetMetadataAsync(plain);
        Assert.Equal(2, year.Requests.Count);

        var uncached = Serving("{}", ("Cache-Control", "max-age=60"));
        var disabled = Http(uncached, new() { DisableCache = true });
        await disabled.GetMetadataAsync(good);
        await disabled.GetMetadataAsync(good);
        Assert.Equal(2, uncached.Requests.Count);
    }

    [Fact] // DC-342
    public async Task FullCache()
    {
        var stub = Serving("{}", ("Cache-Control", "max-age=10"));
        // Room for two entries of about 280 bytes.
        var resolver = new HttpTypeMetadataResolver(new() { HttpClient = stub.Client }, 600);
        var now = Now;
        resolver.Now = () => now;
        var integrity = TypeMetadataIntegrity.Create(Bytes("{}"));
        TypeMetadataRef Pinned(string n) => new("https://t.example/" + n, integrity);
        var live = new TypeMetadataRef("https://t.example/live");
        async Task<int> Fetches(TypeMetadataRef reference)
        {
            var before = stub.Requests.Count;
            await resolver.GetMetadataAsync(reference);
            return stub.Requests.Count - before;
        }
        await Fetches(Pinned("1"));
        now = Now.AddSeconds(1);
        await Fetches(live);
        now = Now.AddSeconds(12); // live has expired: it goes first, the pinned one stays
        await Fetches(Pinned("2"));
        Assert.Equal(0, await Fetches(Pinned("1")));
        Assert.Equal(0, await Fetches(Pinned("2")));
        now = Now.AddSeconds(13); // nothing expired: the oldest pinned goes
        await Fetches(Pinned("3"));
        Assert.Equal(0, await Fetches(Pinned("2")));
        Assert.Equal(0, await Fetches(Pinned("3")));
        Assert.Equal(1, await Fetches(Pinned("1")));
    }

    [Fact] // DC-343, DC-344
    public async Task BlockedAndRedirects()
    {
        var e = await Assert.ThrowsAsync<FetchException>(() =>
            new HttpTypeMetadataResolver().GetMetadataAsync(new TypeMetadataRef("https://127.0.0.1:1/a")));
        Assert.Equal(FetchError.AddressBlocked, e.Kind);

        var stub = new Stub(r => r.RequestUri!.Host == "types.example" ? Redirect("https://other.example/a") : Response("{}"));
        var resolver = Http(stub, new() { TrustedPublisherOrigins = ["https://types.example", "https://other.example"] });
        foreach (var reference in new[] { new TypeMetadataRef(Url1), new TypeMetadataRef(Url1, TypeMetadataIntegrity.Create(Bytes("{}"))) })
        {
            e = await Assert.ThrowsAsync<FetchException>(() => resolver.GetMetadataAsync(reference));
            Assert.Equal(FetchError.RedirectNotAllowed, e.Kind);
        }
        Assert.Equal(2, stub.Requests.Count);
        Assert.Equal(Bytes("{}"), await Http(stub, new() { Redirects = RedirectPolicy.Any }).GetMetadataAsync(new TypeMetadataRef(Url1)));
        Assert.Equal(Bytes("{}"), await Http(stub, new() { Redirects = RedirectPolicy.To("https://other.example") })
            .GetMetadataAsync(new TypeMetadataRef(Url1)));

        // A parent in the extends chain is judged the same way.
        var chain = new Stub(r => r.RequestUri!.AbsolutePath == "/a" ? Response(Doc("\"extends\":\"https://types.example/b\"", Url1))
            : r.RequestUri.Host == "types.example" ? Redirect("https://other.example/b") : Response(Doc("", "https://types.example/b")));
        e = await Assert.ThrowsAsync<FetchException>(() => TypeMetadata.LoadAsync(Http(chain), new TypeMetadataRef(Url1)));
        Assert.Equal(FetchError.RedirectNotAllowed, e.Kind);
    }
}
