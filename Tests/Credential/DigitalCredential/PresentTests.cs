using Xunit;
using Pila.CredentialSdk.DidComm.Credential.DigitalCredential;
using Pila.CredentialSdk.DidComm.Credential.Jose;
using static Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential.Shared;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential;

public class PresentTests
{
    private static Task<DcCredential> Nested() => Issue(Request(
        Obj("""
            {"address":{"street":"s","country":"c"},"degrees":[{"type":"a","year":1},{"year":2},{"type":"c"}],
             "list":["x","y","z"],"plain":"p","mixed":[{"k":1},"text"]}
            """),
        Paths(P("address"), P("address", "street"), P("address", "country"), P("degrees"), P("degrees", 0), P("degrees", 1),
            P("degrees", 0, "type"), P("list"), P("list", 0), P("list", 1), P("list", 2))));

    private static async Task<string[]> Revealed(DcCredential c, params object?[][] paths)
    {
        var p = await c.PresentAsync(new PresentRequest { Reveal = paths });
        Assert.EndsWith("~", p.Serialize());
        return Disclosures(p).Select(d => d.Name != "" ? d.Name : ToJson(d.Value)).ToArray();
    }

    [Fact] // DC-038, DC-039, DC-040, DC-047
    public async Task AncestorsNeverDescendants()
    {
        var c = await Nested();
        Assert.Equal(["country", "address"], await Revealed(c, P("address", "country")));
        Assert.Empty(await Revealed(c));
        Assert.Equal(["country", "address"], await Revealed(c, P("address", "country"), P("address", "country")));
        Assert.Equal(["address"], await Revealed(c, P("address")));
        var all = Disclosures(c).Select(d => d.Encoded).ToList();
        var sent = Disclosures(await c.PresentAsync(new PresentRequest { Reveal = Paths(P("address", "street"), P("address", "country")) }))
            .Select(d => all.IndexOf(d.Encoded)).ToList();
        Assert.Equal(sent.Order(), sent);
    }

    [Fact] // DC-041, DC-042, DC-043, DC-044
    public async Task Arrays()
    {
        var c = await Nested();
        Assert.Equal(4, (await Revealed(c, P("list", null))).Length);
        Assert.Equal(["\"y\"", "list"], await Revealed(c, P("list", 1)));
        Assert.Equal(["list"], await Revealed(c, P("list")));
        // The element without "type" is dropped.
        Assert.Equal(3, (await Revealed(c, P("degrees", null, "type"))).Length);
    }

    [Theory] // DC-045, DC-046
    [InlineData("[]")]
    [InlineData("""["nope"]""")]
    [InlineData("""["list",9]""")]
    [InlineData("""["list",-1]""")]
    [InlineData("""["list",1.5]""")]
    [InlineData("""["address",0]""")]
    [InlineData("""["address",null]""")]
    [InlineData("""["plain","k"]""")]
    [InlineData("""["mixed",null,"k"]""")]
    public async Task BadPath(string path)
    {
        var parsed = (List<object?>)JoseJson.Decode(System.Text.Encoding.UTF8.GetBytes(path))!;
        var components = parsed.Select(e => e is JsonNumber n ? (n.Value.Contains('.') ? (object)double.Parse(n.Value) : int.Parse(n.Value)) : e).ToArray();
        var c = await Nested();
        var e2 = await Assert.ThrowsAsync<JoseException>(() => c.PresentAsync(new PresentRequest { Reveal = Paths(components) }));
        Assert.Equal(JoseError.InvalidArgument, e2.Code);
    }

    [Fact] // DC-048, DC-049, DC-050, DC-051, DC-052
    public async Task KeyBindingCases()
    {
        var c = await Issue(Request(Obj("""{"a":1}"""), Paths(P("a"))) with { HolderKey = HolderPublic });
        var unbound = await c.PresentAsync(new PresentRequest { Reveal = Paths(P("a")) });
        Assert.EndsWith("~", unbound.Serialize());

        var bound = await c.PresentAsync(new PresentRequest { Reveal = Paths(P("a")), KeyBinding = Binding() });
        var (_, _, kb) = SelectiveDisclosure.Split(bound.Serialize());
        var claims = KeyBinding.Verify(kb, HolderPublic, new KbVerifyParams
        {
            Audience = Aud, Nonce = Nonce, Now = Now, MaxAge = TimeSpan.FromMinutes(1), SdHash = KeyBinding.SdHash(unbound.Serialize()),
        });
        Assert.Equal(["aud", "iat", "nonce", "sd_hash"], claims.Keys.Order(StringComparer.Ordinal));
        var result = await Verify(bound.Serialize(), Bound);
        Assert.True(result.KeyBound);

        IsJose(JoseError.Malformed, await Assert.ThrowsAsync<JoseException>(() => bound.PresentAsync(new PresentRequest())));
        var wrong = await Assert.ThrowsAsync<JoseException>(() =>
            c.PresentAsync(new PresentRequest { KeyBinding = Binding() with { Signer = Signing.Signer } }));
        IsJose(JoseError.SelfCheck, wrong);
        foreach (var bad in new[] { Binding() with { Audience = "" }, Binding() with { Claims = Obj("""{"sd_hash":"x"}""") } })
        {
            var e = await Assert.ThrowsAsync<JoseException>(() => c.PresentAsync(new PresentRequest { KeyBinding = bad }));
            Assert.Equal(JoseError.InvalidArgument, e.Code);
        }
    }

    private static Task Bind(string payload, params string[] disclosures) =>
        DcCredential.Parse(Token(payload, disclosures)).PresentAsync(new PresentRequest { KeyBinding = Binding() });

    [Fact] // DC-053..057
    public async Task CnfForms()
    {
        var none = await Assert.ThrowsAsync<JoseException>(() => Bind(Plain()));
        Assert.Equal(JoseError.InvalidArgument, none.Code);
        await Assert.ThrowsAsync<KeyBindingUnsupportedException>(() => Bind(Plain(""","cnf":{"kid":"a"}""")));
        var okp = await Assert.ThrowsAsync<KeyBindingUnsupportedException>(() =>
            Bind(Plain(""","cnf":{"jwk":{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}}""")));
        IsJose(JoseError.UnsupportedKey, okp);
        var two = await Assert.ThrowsAsync<JoseException>(() => Bind(Plain(""","cnf":{"jwk":{},"jku":"https://a.example"}""")));
        Assert.Equal(JoseError.Malformed, two.Code);
        foreach (var cnf in new[]
        {
            """{"jwk":{"kty":"oct","k":"AA"}}""", "1", """{"jwk":1}""",
            """{"jwk":{"kty":"EC","crv":"P-256","x":"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}""",
        })
        {
            var e = await Assert.ThrowsAsync<JoseException>(() => Bind(Plain($",\"cnf\":{cnf}")));
            Assert.Equal(JoseError.Malformed, e.Code);
            IsJose(JoseError.BadJwk, e);
        }
    }

    [Fact] // DC-058
    public async Task ConcealedCnf()
    {
        var jwk = ToJson(Jwk.FromPublicKey(HolderPublic));
        var cnf = B64($$"""["salt","cnf",{"jwk":{{jwk}}}]""");
        var jku = B64("""["salt","jku","https://a.example"]""");
        var kid = B64("""["salt","kid","a"]""");
        foreach (var (payload, disclosure) in new[]
        {
            (Plain($",\"_sd\":[\"{Digest(cnf)}\"]"), cnf),
            (Plain($",\"cnf\":{{\"jwk\":{jwk},\"_sd\":[\"{Digest(jku)}\"]}}"), jku),
            (Plain($",\"cnf\":{{\"jwk\":{jwk[..^1]},\"_sd\":[\"{Digest(kid)}\"]}}}}"), kid),
        })
        {
            var e = await Assert.ThrowsAsync<JoseException>(() => Bind(payload, disclosure));
            Assert.Equal(JoseError.Malformed, e.Code);
            Assert.Null(e.InnerException);
        }
    }

    [Fact] // DC-059
    public async Task UnsupportedHeader()
    {
        foreach (var header in new[] { """{"alg":"ES256","crit":["x"],"x":1}""", """{"alg":"ES256","b64":false}""" })
        {
            var c = DcCredential.Parse(Token(Plain(), header: header));
            var e = await Assert.ThrowsAsync<JoseException>(() => c.PresentAsync(new PresentRequest()));
            Assert.Equal(JoseError.UnsupportedHeader, e.Code);
        }
    }
}
