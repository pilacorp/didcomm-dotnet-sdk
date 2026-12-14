using System.Net;
using System.Text;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Pila.CredentialSdk.DidComm.Credential.DigitalCredential;
using Pila.CredentialSdk.DidComm.Credential.Jose;
using Xunit;
using static Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential.Shared;
using Code = Pila.CredentialSdk.DidComm.Credential.DigitalCredential.DigitalCredentialCode;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential;

/// <summary>
/// Go main digitalcredential/didresolver tests (didresolver_test.go, acceptkey_test.go, e2e_test.go), against local
/// stubs. The key fixtures are Go's, written down there from outside the code under test.
/// </summary>
public class DidResolverTests
{
    private const string TestDid = "did:example:123";
    private const string VmId = TestDid + "#k";
    private const string Ns = "https://www.w3.org/ns/did#";

    private const string MultikeyCid = "zDnaerx9CtbPJ1q36T5Ln5wYt3MQYeGRG5ehnPAmxcf5mDZpv";
    private const string MultikeyCidX = "8a0ac59a2d3086e8a12a78fd4773a6d52a0ca61ef6c1419e15a05bcc6dafce7b";
    private const string MultikeyCidY = "79fb17e5bd74c7cca3cab8f89f2de919f2dc63b5dbcb52b382a39daa7b2b2483";
    private const string MultikeyReal = "zDnaeU4G2ntJq9dKjL6T5qpK1wpfoBZcoSgTPhr7qB2cjtrMq";
    private const string MultikeyRealX = "35df2cece6e82ddd2508ace0c1c16e5336c3a2abee8fa7a8b72f0a8f72f17754";
    private const string MultikeyRealY = "6429b5459958315ec947062cc202e635cb2cbc0f99871b8ded53262a072e30ce";
    private const string HexReal = "0x02b35b116329ad5ce292030a63deac8a75428d0029325500aac957bfdb63273746";
    private const string HexRealX = "b35b116329ad5ce292030a63deac8a75428d0029325500aac957bfdb63273746";
    private const string HexRealY = "4442c01f55fcdac94f902f2092249e899cf995a9ac764cac045de45c3f403db8";
    private const string SecpGx = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    private const string SecpGy = "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
    private const string HexType = "EcdsaSecp256k1VerificationKey2019";

    private static readonly DateTimeOffset At = new(2026, 11, 5, 12, 0, 0, TimeSpan.Zero);
    private static readonly string Past = Fmt(At.AddHours(-1));
    private static readonly string Future = Fmt(At.AddHours(1));

    private static string Fmt(DateTimeOffset t) => t.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'");

    private static Dictionary<string, object?> MultikeyVm(params object?[] extra)
    {
        var vm = new Dictionary<string, object?> { ["id"] = VmId, ["type"] = "Multikey", ["controller"] = TestDid, ["publicKeyMultibase"] = MultikeyCid };
        for (var i = 0; i + 1 < extra.Length; i += 2) vm[(string)extra[i]!] = extra[i + 1];
        return vm;
    }

    private static Dictionary<string, object?> Document(object?[]? methods, object? assertion)
    {
        var doc = new Dictionary<string, object?> { ["id"] = TestDid };
        if (methods != null) doc["verificationMethod"] = methods.ToList();
        if (assertion != null) doc["assertionMethod"] = assertion is object?[] a ? a.ToList() : assertion;
        return doc;
    }

    private static object?[] L(params object?[] items) => items;

    private static byte[] Json(object? v) => JoseJson.Encode(v is object?[] a ? a.ToList() : v);

    // Runs GetKeysAsync on a document, bytes or a value to encode, at At.
    private static Task<IReadOnlyList<IssuerPublicKey>> KeysOf(object body, Func<DidKeyInfo, bool>? accept = null) =>
        Resolver(new DidResolverOptions { Resolve = (_, _) => Task.FromResult(body as byte[] ?? Json(body)), AcceptKey = accept }).GetKeysAsync(TestDid);

    private static DidResolver Resolver(DidResolverOptions options) => new(options) { Now = () => At };

    private static async Task<T> Throws<T>(Task task) where T : Exception => await Assert.ThrowsAsync<T>(() => task);

    private static void CheckKey(AsymmetricKeyParameter? key, string curve, string x, string y)
    {
        var k = Assert.IsType<ECPublicKeyParameters>(key);
        Assert.Equal(curve, EcKeys.CurveOf(k.Parameters));
        Assert.Equal(x, k.Q.AffineXCoord.ToBigInteger().ToString(16).PadLeft(64, '0'));
        Assert.Equal(y, k.Q.AffineYCoord.ToBigInteger().ToString(16).PadLeft(64, '0'));
    }

    // ---- construction and iss ----------------------------------------------------

    [Fact]
    public void NewNeedsExactlyOneSource()
    {
        Assert.Throws<JoseException>(() => new DidResolver(new DidResolverOptions()));
        Assert.Throws<JoseException>(() => new DidResolver(new DidResolverOptions { Url = "https://resolver.example", Resolve = (_, _) => Task.FromResult(Array.Empty<byte>()) }));
    }

    // DID Resolution §9.1: "All HTTPS bindings MUST use TLS".
    [Theory]
    [InlineData("http://resolver.example")]
    [InlineData("https://")]
    [InlineData("https://user@resolver.example")]
    [InlineData("https://resolver.example?a=b")]
    [InlineData("https://resolver.example#f")]
    [InlineData("https://resolver.example/a b")]
    [InlineData("not a url")]
    public void NewRefusesAnEndpointThatIsNotHttps(string url) => Assert.Throws<JoseException>(() => new DidResolver(new DidResolverOptions { Url = url }));

    [Theory]
    [InlineData("")]
    [InlineData("https://issuer.example")]
    [InlineData("did:")]
    [InlineData("did:example")]
    [InlineData("did:example:")]
    [InlineData("did:Example:123")]
    [InlineData("did:example:a/b")]
    [InlineData("did:example:a?b")]
    [InlineData("did:example:a#b")]
    [InlineData("did:example:a:")]
    [InlineData("did:example:%2")]
    [InlineData("did:example:%zz")]
    [InlineData("DID:example:123")]
    public async Task RefusesWhatIsNotADidBeforeAnyRequest(string iss)
    {
        var r = Resolver(new DidResolverOptions { Resolve = (_, _) => throw new InvalidOperationException("Resolve is not called for an iss that is not a DID") });
        await Throws<IssuerNotSupportedException>(r.GetKeysAsync(iss));
    }

    [Fact]
    public async Task SaysWhatToSupply()
    {
        var r = Resolver(new DidResolverOptions { Url = "https://resolver.example" });
        Assert.Contains("has no iss", (await Throws<IssuerNotSupportedException>(r.GetKeysAsync(""))).Message);
        Assert.Contains("use IssuerMetadataResolver", (await Throws<IssuerNotSupportedException>(r.GetKeysAsync("https://issuer.example"))).Message);
    }

    // ---- reading a document ------------------------------------------------------

    // A document as a real resolver writes it: every material property present, the unused ones empty, metadata embedded.
    [Fact]
    public async Task ReadsARealDocument()
    {
        var body = Encoding.UTF8.GetBytes($$"""
            {"@context": ["https://www.w3.org/ns/did/v1", "https://www.w3.org/ns/cid/v1"],
             "id": "did:example:123", "controller": "did:example:issuer", "didDocumentMetadata": {"type": "people"},
             "assertionMethod": ["did:example:123#key-1", "did:example:123#key-2"],
             "authentication": ["did:example:123#key-1", "did:example:123#key-2"],
             "verificationMethod": [
               {"id": "did:example:123#key-1", "type": "EcdsaSecp256k1VerificationKey2019", "controller": "did:example:123",
                "publicKeyHex": "{{HexReal}}", "publicKeyMultibase": ""},
               {"id": "did:example:123#key-2", "type": "Multikey", "controller": "did:example:123",
                "publicKeyHex": "", "publicKeyMultibase": "{{MultikeyReal}}"}]}
            """);
        var keys = await KeysOf(body);
        Assert.Equal(["did:example:123#key-1", "did:example:123#key-2"], keys.Select(k => k.Kid));
        CheckKey(keys[0].PublicKey, EcKeys.Secp256k1, HexRealX, HexRealY);
        CheckKey(keys[1].PublicKey, EcKeys.P256, MultikeyRealX, MultikeyRealY);
    }

    // DID Resolution §7: the same document wrapped in a result reads the same.
    [Fact]
    public async Task ReadsAResolutionResult()
    {
        var keys = await KeysOf(new Dictionary<string, object?>
        {
            ["didDocument"] = Document(L(MultikeyVm()), L(VmId)),
            ["didResolutionMetadata"] = new Dictionary<string, object?> { ["contentType"] = "application/did" },
            ["didDocumentMetadata"] = new Dictionary<string, object?> { ["deactivated"] = false },
        });
        CheckKey(Assert.Single(keys).PublicKey, EcKeys.P256, MultikeyCidX, MultikeyCidY);
    }

    [Fact]
    public async Task RefusesAnUnusableResolution()
    {
        var good = Document(L(MultikeyVm()), L(VmId));
        Dictionary<string, object?> WithId(object? id) { var d = Document(L(MultikeyVm()), L(VmId)); d["id"] = id; return d; }
        var cases = new Dictionary<string, object>
        {
            ["not JSON"] = "<html>"u8.ToArray(),
            ["not an object"] = "[]"u8.ToArray(),
            ["duplicate member"] = """{"id":"did:example:123","id":"did:example:123"}"""u8.ToArray(),
            ["null didDocument"] = new Dictionary<string, object?> { ["didDocument"] = null },
            ["didDocument a string"] = new Dictionary<string, object?> { ["didDocument"] = "x" },
            ["result with error"] = new Dictionary<string, object?>
            {
                ["didDocument"] = good,
                ["didResolutionMetadata"] = new Dictionary<string, object?> { ["error"] = new Dictionary<string, object?> { ["type"] = Ns + "NOT_FOUND" } },
            },
            ["deactivated result"] = new Dictionary<string, object?> { ["didDocument"] = good, ["didDocumentMetadata"] = new Dictionary<string, object?> { ["deactivated"] = true } },
            ["deactivated, metadata in the document"] = new Dictionary<string, object?>
            {
                ["id"] = TestDid, ["didDocumentMetadata"] = new Dictionary<string, object?> { ["deactivated"] = true },
                ["verificationMethod"] = L(MultikeyVm()).ToList(), ["assertionMethod"] = L(VmId).ToList(),
            },
            ["no id"] = new Dictionary<string, object?> { ["assertionMethod"] = new List<object?>() },
            ["another id"] = WithId("did:example:124"),
            ["id in another case"] = WithId("did:example:ABC"),
            ["id not a string"] = WithId(1),
            ["assertionMethod a string"] = Document(L(MultikeyVm()), VmId),
            ["assertionMethod a number"] = Document(L(MultikeyVm()), L(1)),
            ["verificationMethod a map"] = new Dictionary<string, object?> { ["id"] = TestDid, ["verificationMethod"] = new Dictionary<string, object?>() },
            ["verificationMethod number"] = Document(L(1), L(VmId)),
        };
        foreach (var (name, body) in cases)
        {
            var e = await Record.ExceptionAsync(() => KeysOf(body));
            Assert.True(e is NoUsableKeyException, $"{name}: {e}");
        }
        Assert.Contains("no DID document", (await Throws<NoUsableKeyException>(KeysOf(new Dictionary<string, object?> { ["didDocument"] = null }))).Message);
    }

    // Which verification methods come back: CID §2.2, §2.3.2, §3.3.
    [Fact]
    public async Task ReturnsOnlyAssertionMethods()
    {
        const string other = "did:example:999";
        var cases = new (string Name, Dictionary<string, object?> Doc, string[] Want)[]
        {
            ("reference", Document(L(MultikeyVm()), L(VmId)), [VmId]),
            ("relative reference", Document(L(MultikeyVm()), L("#k")), [VmId]),
            ("relative method id", Document(L(MultikeyVm("id", "#k")), L(VmId)), [VmId]),
            ("embedded", Document(null, L(MultikeyVm())), [VmId]),
            ("referenced twice", Document(L(MultikeyVm()), L(VmId, "#k")), [VmId]),
            ("no assertionMethod", Document(L(MultikeyVm()), null), []),
            ("reference not defined", Document(L(MultikeyVm()), L(TestDid + "#gone")), []),
            ("another document", Document(L(MultikeyVm("id", other + "#k")), L(other + "#k")), []),
            ("embedded elsewhere", Document(null, L(MultikeyVm("id", other + "#k"))), []),
            ("no fragment", Document(null, L(MultikeyVm("id", TestDid + "#"))), []),
            ("another controller", Document(L(MultikeyVm("controller", other)), L(VmId)), []),
            ("no controller", Document(L(MultikeyVm("controller", null)), L(VmId)), []),
            ("revoked", Document(L(MultikeyVm("revoked", Past)), L(VmId)), []),
            ("revoked now", Document(L(MultikeyVm("revoked", Fmt(At))), L(VmId)), []),
            ("revoked later", Document(L(MultikeyVm("revoked", Future)), L(VmId)), [VmId]),
            ("expired", Document(L(MultikeyVm("expires", Past)), L(VmId)), []),
            ("expires now", Document(L(MultikeyVm("expires", Fmt(At))), L(VmId)), []),
            ("expires later", Document(L(MultikeyVm("expires", Future)), L(VmId)), [VmId]),
            ("revoked not a time", Document(L(MultikeyVm("revoked", "soon")), L(VmId)), []),
            ("revoked empty", Document(L(MultikeyVm("revoked", "")), L(VmId)), []),
            ("expires not a string", Document(L(MultikeyVm("expires", 1)), L(VmId)), []),
            ("no material", Document(L(MultikeyVm("publicKeyMultibase", "")), L(VmId)), []),
            ("two materials", Document(L(MultikeyVm("publicKeyHex", HexReal, "type", HexType)), L(VmId)), []),
            ("multikey and JWK", Document(L(MultikeyVm("publicKeyJwk", new Dictionary<string, object?> { ["kty"] = "EC" })), L(VmId)), []),
            ("bad key beside a good", Document(L(MultikeyVm("id", "#bad", "publicKeyMultibase", "x"), MultikeyVm()), L("#bad", "#k")), [VmId]),
        };
        foreach (var (name, doc, want) in cases)
            Assert.True(want.SequenceEqual((await KeysOf(doc)).Select(k => k.Kid)), name);
    }

    [Fact]
    public async Task ReadsKeyMaterial()
    {
        const string compressedG = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        // RFC 7515 §A.3 gives this P-256 key.
        var p256 = new Dictionary<string, object?> { ["kty"] = "EC", ["crv"] = "P-256", ["x"] = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", ["y"] = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0" };
        Dictionary<string, object?> Vm(params object?[] extra) => MultikeyVm([.. new object?[] { "publicKeyMultibase", "" }, .. extra]);
        var cases = new (string Name, Dictionary<string, object?> Vm, string? Curve, string X, string Y)[]
        {
            ("hex compressed", Vm("type", HexType, "publicKeyHex", compressedG), EcKeys.Secp256k1, SecpGx, SecpGy),
            ("hex with 0x", Vm("type", HexType, "publicKeyHex", "0x" + compressedG), EcKeys.Secp256k1, SecpGx, SecpGy),
            ("hex uncompressed", Vm("type", HexType, "publicKeyHex", "04" + SecpGx + SecpGy), EcKeys.Secp256k1, SecpGx, SecpGy),
            ("JWK P-256", Vm("type", "JsonWebKey", "publicKeyJwk", p256), EcKeys.P256,
                "7fcdce2770f6c45d4183cbee6fdb4b7b580733357be9ef13bacf6e3c7bd15445", "c7f144cd1bbd9b7e872cdfedb9eeb9f4b3695d6ea90b24ad8a4623288588e5ad"),
            ("bad hex", Vm("type", HexType, "publicKeyHex", "zz"), null, "", ""),
            ("hex short", Vm("type", HexType, "publicKeyHex", "02ab"), null, "", ""),
            ("hex hybrid prefix", Vm("type", HexType, "publicKeyHex", "06" + SecpGx + SecpGy), null, "", ""),
            ("hex off the curve", Vm("type", HexType, "publicKeyHex", "04" + SecpGx + SecpGx), null, "", ""),
            ("hex on another type", Vm("type", "Multikey", "publicKeyHex", compressedG), null, "", ""),
            ("JWK with d", Vm("type", "JsonWebKey", "publicKeyJwk", new Dictionary<string, object?>(p256) { ["d"] = "AAAA" }), null, "", ""),
            ("JWK P-384", Vm("type", "JsonWebKey", "publicKeyJwk", new Dictionary<string, object?> { ["kty"] = "EC", ["crv"] = "P-384", ["x"] = "AA", ["y"] = "AA" }), null, "", ""),
            ("JWK not a map", Vm("type", "JsonWebKey", "publicKeyJwk", "x"), null, "", ""),
            ("Ed25519 header", Vm("publicKeyMultibase", "z6MkmM42vxfqZQsv4ehtTjFFxQ4sQKS2w6WR7emozFAn5cxu"), null, "", ""),
            ("not base58btc", Vm("publicKeyMultibase", "u" + MultikeyCid[1..]), null, "", ""),
            ("bad character", Vm("publicKeyMultibase", "z0" + MultikeyCid[2..]), null, "", ""),
            ("too long", Vm("publicKeyMultibase", MultikeyCid + "1"), null, "", ""),
            ("far too long", Vm("publicKeyMultibase", "z" + new string('2', 1 << 16)), null, "", ""),
            ("too short", Vm("publicKeyMultibase", "z2"), null, "", ""),
            ("header low byte", Vm("publicKeyMultibase", "zDnbxujE5xXpsFuopUBoiErzmZrk4ch9znvmzCCyCxUQFRQqY"), null, "", ""),
            ("header high byte", Vm("publicKeyMultibase", "zDtNK7wgcGtG2AtSZMcDoTqpJgqYqhT3nGbFuzrRG5WgFVtZp"), null, "", ""),
            ("bad point prefix", Vm("publicKeyMultibase", "zDnafTQmwtAtVbvWdbEucYHuURo1b9Fhua4qyMGgcLVwJFUKU"), null, "", ""),
            ("off the curve", Vm("publicKeyMultibase", "zDnaeQRy3dcKsKa1zmKtVKsTy3m2HYoQnFnfKuxD6HfSTQgYg"), null, "", ""),
            ("over 35 bytes", Vm("publicKeyMultibase", "z" + new string('z', 48)), null, "", ""),
            ("one bit over", Vm("publicKeyMultibase", "zfL7X2vkRH5HMzrbrKNYrkddfVa1phBcWNSXPt9R39ZJbGHAS"), null, "", ""),
            ("bad last character", Vm("publicKeyMultibase", "zDnaeQRy3dcKsKa1zmKtVKsTy3m2HYoQnFnfKuxD6HfSTQgd0"), null, "", ""),
            ("hex odd length", Vm("type", HexType, "publicKeyHex", compressedG + "a"), null, "", ""),
            ("JWK beside a Multikey", Vm("type", "JsonWebKey", "publicKeyJwk", p256, "publicKeyMultibase", MultikeyCid), null, "", ""),
        };
        foreach (var (name, vm, curve, x, y) in cases)
        {
            var keys = await KeysOf(Document(L(vm), L(VmId)));
            if (curve == null) Assert.True(keys.Count == 0, name);
            else CheckKey(Assert.Single(keys).PublicKey, curve, x, y);
        }
    }

    // Two different definitions of one id in one set are refused: otherwise a clean copy would bring back a key the other revokes.
    [Fact]
    public async Task RefusesAnIdDefinedTwice()
    {
        var cases = new Dictionary<string, Dictionary<string, object?>>
        {
            ["reference and embedded"] = Document(L(MultikeyVm("revoked", Past)), L(VmId, MultikeyVm())),
            ["embedded twice"] = Document(null, L(MultikeyVm("revoked", Past), MultikeyVm())),
            ["relative and absolute"] = Document(null, L(MultikeyVm("revoked", Past), MultikeyVm("id", "#k"))),
            ["twice in verificationMethod"] = Document(L(MultikeyVm("revoked", Past), MultikeyVm()), L(VmId)),
        };
        foreach (var (name, doc) in cases)
            Assert.True(await Record.ExceptionAsync(() => KeysOf(doc)) is NoUsableKeyException, name);
    }

    // assertionMethod alone says which keys assert: an embedded method is used as written, whatever verificationMethod
    // holds, and an equal copy is no conflict.
    [Fact]
    public async Task ReadsAnEmbeddedMethodAsWritten()
    {
        var cases = new (string Name, Dictionary<string, object?> Doc, int Want)[]
        {
            ("same copy in both sets", Document(L(MultikeyVm()), L(MultikeyVm())), 1),
            ("same copy embedded twice", Document(null, L(MultikeyVm(), MultikeyVm())), 1),
            ("same copy twice, one reference", Document(L(MultikeyVm(), MultikeyVm()), L(VmId)), 1),
            ("reference and same copy", Document(L(MultikeyVm()), L(VmId, MultikeyVm())), 1),
            ("clean embedded, revoked in the list", Document(L(MultikeyVm("revoked", Past)), L(MultikeyVm())), 1),
            ("revoked embedded, clean in the list", Document(L(MultikeyVm()), L(MultikeyVm("revoked", Past))), 0),
        };
        foreach (var (name, doc, want) in cases) Assert.True(want == (await KeysOf(doc)).Count, name);
    }

    // ---- the error type of a result ----------------------------------------------

    // An error in didResolutionMetadata keeps the meaning the status table of §9.1 gives its type on the HTTP binding.
    [Fact]
    public async Task ReadsTheErrorTypeOfAResult()
    {
        var cases = new (object Type, Type? Want)[]
        {
            (Ns + "INVALID_DID", typeof(IssuerNotSupportedException)), (Ns + "INVALID_DID_URL", typeof(IssuerNotSupportedException)),
            (Ns + "INVALID_OPTIONS", typeof(IssuerNotSupportedException)), (Ns + "METHOD_NOT_SUPPORTED", typeof(IssuerNotSupportedException)),
            (Ns + "FEATURE_NOT_SUPPORTED", typeof(IssuerNotSupportedException)), (Ns + "NOT_FOUND", typeof(NoUsableKeyException)),
            (Ns + "INTERNAL_ERROR", null), (Ns + "INVALID_DID_DOCUMENT", null), (Ns + "REPRESENTATION_NOT_SUPPORTED", null),
            ("https://other.example/errors#NOT_FOUND", null), ("NOT_FOUND", null), ("notFound", null), (1, null),
        };
        foreach (var (type, want) in cases)
        {
            var result = new Dictionary<string, object?>
            {
                ["didResolutionMetadata"] = new Dictionary<string, object?>
                    { ["error"] = new Dictionary<string, object?> { ["type"] = type, ["title"] = "RESOLVER-TITLE", ["detail"] = "RESOLVER-DETAIL" } },
                ["didDocument"] = null, ["didDocumentMetadata"] = new Dictionary<string, object?>(),
            };
            var e = await Assert.ThrowsAnyAsync<Exception>(() => KeysOf(result));
            if (want != null) Assert.IsType(want, e);
            else Assert.False(e is IssuerNotSupportedException or NoUsableKeyException, $"{type}: {e}");
            Assert.DoesNotContain("RESOLVER-", e.Message);
        }
        // An error that is not an object, as resolvers before RFC 9457 wrote it.
        var text = await Assert.ThrowsAnyAsync<Exception>(() => KeysOf(new Dictionary<string, object?>
            { ["didResolutionMetadata"] = new Dictionary<string, object?> { ["error"] = "notFound" } }));
        Assert.False(text is IssuerNotSupportedException or NoUsableKeyException);
    }

    // Through Chain, a refusal in the body moves the issuer to the next resolver.
    [Fact]
    public async Task ChainPassesARefusalInTheBody()
    {
        var refusing = Resolver(new DidResolverOptions
        {
            Resolve = (_, _) => Task.FromResult("""{"didResolutionMetadata":{"error":{"type":"https://www.w3.org/ns/did#METHOD_NOT_SUPPORTED"}},"didDocument":null}"""u8.ToArray()),
        });
        var next = Resolver(new DidResolverOptions { Resolve = (_, _) => Task.FromResult(Json(Document(L(MultikeyVm()), L(VmId)))) });
        Assert.Single(await IssuerKeys.Chain(refusing, next).GetKeysAsync(TestDid));
    }

    // deactivated wins over an error, as 410 overrides every other status of §9.1.
    [Fact]
    public async Task ReadsDeactivatedBeforeAnError()
    {
        foreach (var type in new[] { "INTERNAL_ERROR", "METHOD_NOT_SUPPORTED", "INVALID_DID_DOCUMENT" })
        {
            await Throws<NoUsableKeyException>(KeysOf(new Dictionary<string, object?>
            {
                ["didResolutionMetadata"] = new Dictionary<string, object?> { ["error"] = new Dictionary<string, object?> { ["type"] = Ns + type } },
                ["didDocument"] = null,
                ["didDocumentMetadata"] = new Dictionary<string, object?> { ["deactivated"] = true },
            }));
        }
    }

    // Errors of a resolver of the caller's keep their meaning.
    [Fact]
    public async Task PassesOnTheErrorOfAResolve()
    {
        var cause = new IOException("store down");
        var r = Resolver(new DidResolverOptions { Resolve = (_, _) => throw cause });
        Assert.Same(cause, await Assert.ThrowsAsync<IOException>(() => r.GetKeysAsync(TestDid)));
    }

    // ---- the HTTP binding --------------------------------------------------------

    private static DidResolver Served(Func<HttpRequestMessage, HttpResponseMessage> respond, out Stub stub)
    {
        stub = new Stub(respond);
        return Resolver(new DidResolverOptions { Url = "https://resolver.example/1.0/identifiers/", HttpClient = stub.Client });
    }

    [Fact]
    public async Task HttpBindingRequest()
    {
        const string did = "did:example:a%2Fb";
        var r = Served(_ => Response("{\"didDocument\":{\"id\":\"" + did + "\"}}", "application/did-resolution"), out var stub);
        Assert.Empty(await r.GetKeysAsync(did));
        var request = Assert.Single(stub.Requests);
        // The server decodes once and must get the DID back byte for byte.
        Assert.Equal("/1.0/identifiers/" + did.Replace("%", "%25"), request.RequestUri!.AbsolutePath);
        Assert.StartsWith("application/did-resolution", string.Join(", ", request.Headers.GetValues("Accept")));
    }

    // DID Resolution §9.1, the table of status codes.
    [Theory]
    [InlineData(400, 'S')]
    [InlineData(501, 'S')]
    [InlineData(404, 'K')]
    [InlineData(410, 'K')]
    [InlineData(406, 'F')]
    [InlineData(500, 'F')]
    [InlineData(503, 'F')]
    public async Task HttpBindingStatus(int status, char want)
    {
        var r = Served(_ => Response("", null, (HttpStatusCode)status), out _);
        var e = await Assert.ThrowsAnyAsync<Exception>(() => r.GetKeysAsync(TestDid));
        switch (want)
        {
            case 'S': Assert.IsType<IssuerNotSupportedException>(e); break;
            case 'K': Assert.IsType<NoUsableKeyException>(e); break;
            default:
                // A failure alone, so a failure never reads as an answer.
                var fetch = Assert.IsType<FetchException>(e);
                Assert.Equal((FetchError.Status, status), (fetch.Kind, fetch.StatusCode));
                break;
        }
    }

    [Fact]
    public async Task HttpBindingRefusals()
    {
        async Task Fails(FetchError kind, Func<HttpRequestMessage, HttpResponseMessage> respond)
        {
            var e = await Assert.ThrowsAsync<FetchException>(() => Served(respond, out _).GetKeysAsync(TestDid));
            Assert.Equal(kind, e.Kind);
        }
        await Fails(FetchError.RedirectNotAllowed, _ => Redirect("https://other.example/x"));
        await Fails(FetchError.RedirectTargetNotAllowed, _ => Redirect("http://other.example/x"));
        var hops = 0;
        await Fails(FetchError.TooManyRedirects, r => { hops++; return Redirect(r.RequestUri!.AbsolutePath); });
        Assert.Equal(4, hops); // the first request and 3 redirects
        await Fails(FetchError.ContentTypeNotAccepted, _ => Response("", "text/html"));
        await Fails(FetchError.BodyTooLarge, _ => Response(new string(' ', (1 << 20) + 1), "application/json"));
    }

    // The default client refuses a resolver on an address that is not globally reachable; the failure tells that from an answer.
    [Fact]
    public async Task DefaultClientRefusesALocalAddress()
    {
        var r = Resolver(new DidResolverOptions { Url = "https://127.0.0.1:9" });
        Assert.Equal(FetchError.AddressBlocked, (await Assert.ThrowsAsync<FetchException>(() => r.GetKeysAsync(TestDid))).Kind);
    }

    [Fact]
    public async Task HonoursCancellation()
    {
        var r = Served(_ => Response(""), out _);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => r.GetKeysAsync(TestDid, new CancellationToken(true)));
    }

    // ---- accepting keys ----------------------------------------------------------

    // The rule of CID §2.2, a key verifies before its revoked and expires times and not at or after them, except that a key
    // revoked for a stated reason other than keyCompromise outlives its revoked time.
    [Fact]
    public void DefaultAcceptKeyRule()
    {
        DateTimeOffset before = At.AddSeconds(-1), after = At.AddSeconds(1);
        DidKeyInfo K(DateTimeOffset? revoked = null, DateTimeOffset? expires = null, string reason = "") => new("id", revoked, expires, reason, At);
        var cases = new (string Name, DidKeyInfo Key, bool Want)[]
        {
            ("no time", K(), true), ("revoked later", K(after), true), ("revoked at", K(At), false), ("revoked before", K(before), false),
            ("expires later", K(null, after), true), ("expires at", K(null, At), false), ("expires before", K(null, before), false),
            ("revoked later, expired", K(after, before), false),
            ("superseded, revoked", K(before, null, "superseded"), true), ("superseded, revoked at", K(At, null, "superseded"), true),
            ("superseded, expired", K(before, before, "superseded"), false), ("compromised, revoked", K(before, null, "keyCompromise"), false),
            ("no reason, revoked", K(before), false), ("other reason, revoked", K(before, null, "cessationOfOperation"), true),
            ("other reason, expired", K(before, before, "cessationOfOperation"), false),
        };
        foreach (var (name, key, want) in cases) Assert.True(want == DidResolver.DefaultAcceptKey(key), name);
    }

    // AcceptKey is given what the document says, for keys in force as well, and its answer alone decides.
    [Fact]
    public async Task AcceptKeyIsGivenWhatTheDocumentSays()
    {
        DateTimeOffset past = At.AddHours(-1), later = At.AddHours(1);
        var cases = new (string Name, Dictionary<string, object?> Vm, DidKeyInfo Want)[]
        {
            ("in force", MultikeyVm(), new(VmId, null, null, "", At)),
            ("revoked later", MultikeyVm("revoked", Future), new(VmId, later, null, "", At)),
            ("revoked with a reason", MultikeyVm("revoked", Past, "revocationReason", "superseded"), new(VmId, past, null, "superseded", At)),
            ("a reason that is not a string", MultikeyVm("revoked", Past, "revocationReason", 5), new(VmId, past, null, "", At)),
            ("expired", MultikeyVm("expires", Past), new(VmId, null, past, "", At)),
            ("revoked, expiry still ahead", MultikeyVm("revoked", Past, "expires", Future, "revocationReason", "keyCompromise"), new(VmId, past, later, "keyCompromise", At)),
        };
        foreach (var (name, vm, want) in cases)
        {
            foreach (var accept in new[] { true, false })
            {
                var got = new List<DidKeyInfo>();
                var keys = await KeysOf(Document(L(vm), L(VmId)), k => { got.Add(k); return accept; });
                Assert.True(got.Count == 1 && got[0] == want, $"{name}: {string.Join(";", got)}");
                Assert.True((keys.Count == 1) == accept, name);
            }
        }
    }

    // Without AcceptKey, GetKeysAsync applies DefaultAcceptKey to what the document says.
    [Fact]
    public async Task UsesDefaultAcceptKeyWithoutAcceptKey()
    {
        var cases = new (string Name, Dictionary<string, object?> Vm, int Want)[]
        {
            ("in force", MultikeyVm(), 1), ("revoked superseded", MultikeyVm("revoked", Past, "revocationReason", "superseded"), 1),
            ("superseded, expired", MultikeyVm("revoked", Past, "expires", Past, "revocationReason", "superseded"), 0),
            ("revoked other reason", MultikeyVm("revoked", Past, "revocationReason", "cessationOfOperation"), 1),
            ("revoked compromised", MultikeyVm("revoked", Past, "revocationReason", "keyCompromise"), 0),
            ("revoked, no reason", MultikeyVm("revoked", Past), 0), ("reason not a string", MultikeyVm("revoked", Past, "revocationReason", 5), 0),
            ("expired", MultikeyVm("expires", Past), 0), ("revoked at year one", MultikeyVm("revoked", "0001-01-01T00:00:00Z"), 0),
            ("expires at year one", MultikeyVm("expires", "0001-01-01T00:00:00Z"), 0),
        };
        foreach (var (name, vm, want) in cases) Assert.True(want == (await KeysOf(Document(L(vm), L(VmId)))).Count, name);
    }

    // Go drops only its zero instant (year 1, in any offset). Year 0 and earlier are real past times there, and the soft
    // reason keeps such a key; DidKeyInfo shows one as the first tick after MinValue, which .NET holds.
    [Theory]
    [InlineData("0000-01-01T00:00:00Z", 1)]
    [InlineData("0000-12-31T23:59:59Z", 1)]
    [InlineData("0001-01-01T00:00:00.000000001Z", 1)]
    [InlineData("0001-01-01T00:00:00+01:00", 1)]
    [InlineData("0001-01-01T00:00:00Z", 0)]
    [InlineData("0001-01-01T01:00:00+01:00", 0)]
    public async Task OnlyGoZeroTimeDropsTheKey(string revoked, int want)
    {
        var got = new List<DidKeyInfo>();
        var keys = await KeysOf(Document(L(MultikeyVm("revoked", revoked, "revocationReason", "superseded")), L(VmId)), k => { got.Add(k); return true; });
        Assert.Equal(want, keys.Count);
        Assert.Equal(want, got.Count);
        if (want == 1) Assert.True(got[0].Revoked < At && got[0].Revoked > DateTimeOffset.MinValue);
        Assert.Equal(want, (await KeysOf(Document(L(MultikeyVm("revoked", revoked, "revocationReason", "superseded")), L(VmId)))).Count);
    }

    // Go: a nil Resolve result reads as no JSON object; Url "" is unset, so Url "" with Resolve set builds.
    [Fact]
    public async Task NullResolveResultAndEmptyUrl()
    {
        var r = Resolver(new DidResolverOptions { Url = "", Resolve = (_, _) => Task.FromResult<byte[]>(null!) });
        Assert.Contains("not a valid JSON object", (await Throws<NoUsableKeyException>(r.GetKeysAsync(TestDid))).Message);
        Assert.Throws<JoseException>(() => new DidResolver(new DidResolverOptions { Url = "" }));
    }

    // A method it cannot use never reaches AcceptKey, so it cannot bring back a key the document does not offer.
    [Fact]
    public async Task AcceptKeyIsNotCalledForAKeyItCannotUse()
    {
        const string other = "did:example:999";
        var cases = new Dictionary<string, Dictionary<string, object?>>
        {
            ["revoked not a time"] = Document(L(MultikeyVm("revoked", "soon")), L(VmId)),
            ["revoked null"] = Document(L(MultikeyVm("revoked", null)), L(VmId)),
            ["revoked, expires garbled"] = Document(L(MultikeyVm("revoked", Past, "expires", "soon")), L(VmId)),
            ["expires not a string"] = Document(L(MultikeyVm("expires", 1)), L(VmId)),
            ["revoked at year one"] = Document(L(MultikeyVm("revoked", "0001-01-01T00:00:00Z")), L(VmId)),
            ["expires at year one"] = Document(L(MultikeyVm("expires", "0001-01-01T00:00:00Z")), L(VmId)),
            ["another controller"] = Document(L(MultikeyVm("controller", other)), L(VmId)),
            ["another document"] = Document(L(MultikeyVm("id", other + "#k")), L(other + "#k")),
            ["not in assertionMethod"] = Document(L(MultikeyVm()), null),
            ["no key it can read"] = Document(L(MultikeyVm("publicKeyMultibase", "zBAD")), L(VmId)),
        };
        foreach (var (name, doc) in cases)
        {
            var calls = 0;
            var keys = await KeysOf(doc, _ => { calls++; return true; });
            Assert.True(calls == 0 && keys.Count == 0, name);
        }
    }

    // Each method is judged on its own: a rotation keeps the old key beside the new, a compromise does not.
    [Fact]
    public async Task DefaultAcceptKeyJudgesEachMethod()
    {
        var old = MultikeyVm("id", "#old", "revoked", Past, "revocationReason", "superseded");
        var stolen = MultikeyVm("id", "#stolen", "revoked", Past, "revocationReason", "keyCompromise");
        var fresh = MultikeyVm("id", "#new");
        var keys = await KeysOf(Document(L(old, stolen, fresh), L("#old", "#stolen", "#new")));
        Assert.Equal([TestDid + "#old", TestDid + "#new"], keys.Select(k => k.Kid));
    }

    // A method listed twice is judged once, whatever AcceptKey answers.
    [Fact]
    public async Task AcceptKeyIsCalledOncePerMethod()
    {
        foreach (var accept in new[] { true, false })
        {
            var calls = 0;
            var keys = await KeysOf(Document(L(MultikeyVm()), L(VmId, "#k")), _ => { calls++; return accept; });
            Assert.True(calls == 1 && (keys.Count == 1) == accept);
        }
    }

    // ---- with Verify and the status checker (Go e2e_test.go) ---------------------

    private const string IssuerDid = "did:example:issuer";

    private static DidResolver ResolverFor(Dictionary<string, object?> vm, Func<DidKeyInfo, bool>? accept = null)
    {
        vm["id"] = IssuerDid + "#key-1";
        vm["controller"] = IssuerDid;
        var body = Json(new Dictionary<string, object?>
        {
            ["id"] = IssuerDid, ["verificationMethod"] = new List<object?> { vm }, ["assertionMethod"] = new List<object?> { IssuerDid + "#key-1" },
        });
        return new DidResolver(new DidResolverOptions
        {
            Url = "https://resolver.example/did/",
            HttpClient = new Stub(r => r.RequestUri!.AbsolutePath.EndsWith("/" + IssuerDid) ? Response(body) : Response("", null, HttpStatusCode.NotFound)).Client,
            AcceptKey = accept,
        });
    }

    private static async Task<(string Compact, Dictionary<string, object?> Vm)> Issuer(bool secp)
    {
        var key = EcKeys.PrivateKey(secp ? EcKeys.Secp256k1 : EcKeys.P256, [(byte)(secp ? 33 : 44)]);
        var pub = EcKeys.PublicKeyOf(key);
        var compact = (await DcCredential.IssueAsync(
            new IssueRequest { Issuer = IssuerDid, Vct = "https://credentials.example/identity_credential", Claims = new Dictionary<string, object?> { ["given_name"] = "Erika" }, Expiry = DateTimeOffset.UtcNow.AddHours(1) },
            new IssuerSigningKey(JwsSigner.PrivateKey(key), pub, IssuerDid + "#key-1"))).Serialize();
        var vm = secp
            ? new Dictionary<string, object?> { ["type"] = HexType, ["publicKeyHex"] = Convert.ToHexString(pub.Q.GetEncoded(true)).ToLowerInvariant() }
            : new Dictionary<string, object?> { ["type"] = "JsonWebKey", ["publicKeyJwk"] = Jwk.FromPublicKey(pub) };
        return (compact, vm);
    }

    private static Task<VerifyResult> VerifyWith(IIssuerKeyResolver issuers, string compact) =>
        DcCredential.Parse(compact).VerifyAsync(issuers, new VerifyOptions { SkipStatusCheck = true, KeyBinding = KeyBindingMode.NotRequired });

    [Fact]
    public async Task VerifiesACredentialOfADidIssuer()
    {
        foreach (var secp in new[] { false, true })
        {
            var (compact, vm) = await Issuer(secp);
            Assert.Equal(IssuerDid, (await VerifyWith(ResolverFor(vm), compact)).Issuer);
        }
    }

    // The key in the document decides: a credential signed by any other key fails.
    [Fact]
    public async Task VerifyRefusesAKeyTheDocumentDoesNotHold()
    {
        var (compact, _) = await Issuer(false);
        var (_, other) = await Issuer(true);
        var p256Other = new Dictionary<string, object?> { ["type"] = "JsonWebKey", ["publicKeyJwk"] = Jwk.FromPublicKey(HolderPublic) };
        foreach (var vm in new[] { other, p256Other })
        {
            var e = await Assert.ThrowsAsync<DigitalCredentialException>(() => VerifyWith(ResolverFor(vm), compact));
            Assert.Equal(Code.SignatureInvalid, e.Code);
        }
    }

    // A consumer who reads only https issuers changes nothing, and the error on a DID says what to supply.
    [Fact]
    public async Task VerifyTellsTheConsumerToSupplyADidResolver()
    {
        var (compact, _) = await Issuer(false);
        var meta = new IssuerMetadataResolver(new IssuerMetadataResolverOptions { HttpClient = new Stub(_ => throw new InvalidOperationException("no request")).Client });
        foreach (var r in new IIssuerKeyResolver[] { meta, IssuerKeys.Chain(meta) })
        {
            var e = await Assert.ThrowsAsync<DigitalCredentialException>(() => VerifyWith(r, compact));
            Assert.Equal(Code.IssuerNotSupported, e.Code);
            Assert.Contains("use DidResolver", e.Message);
        }
    }

    [Fact]
    public async Task ChainReadsBothKindsOfIssuer()
    {
        var (compact, vm) = await Issuer(false);
        var meta = new IssuerMetadataResolver(new IssuerMetadataResolverOptions { HttpClient = new Stub(_ => throw new InvalidOperationException("no request")).Client });
        Assert.Equal(IssuerDid, (await VerifyWith(IssuerKeys.Chain(meta, ResolverFor(vm)), compact)).Issuer);
    }

    // A key rotated out is revoked in the document with the reason superseded. By default its tokens still verify and those
    // of a compromise do not; an AcceptKey that drops the reason keeps CID alone, and one that says no refuses even a key
    // in force.
    [Fact]
    public async Task VerifyWithAcceptKey()
    {
        var revoked = Fmt(DateTimeOffset.UtcNow.AddHours(-1));
        Func<DidKeyInfo, bool> cidOnly = k => DidResolver.DefaultAcceptKey(k with { RevocationReason = "" });
        Func<DidKeyInfo, bool> no = _ => false;
        var cases = new (string Name, bool Revoked, string Reason, Func<DidKeyInfo, bool>? Accept, string? Want)[]
        {
            ("rotated, default", true, "superseded", null, null),
            ("rotated, CID alone", true, "superseded", cidOnly, Code.IssuerKeyNotFound),
            ("retired, default", true, "cessationOfOperation", null, null),
            ("compromise, default", true, "keyCompromise", null, Code.IssuerKeyNotFound),
            ("no reason, default", true, "", null, Code.IssuerKeyNotFound),
            ("in force, default", false, "", null, null),
            ("in force, AcceptKey says no", false, "", no, Code.IssuerKeyNotFound),
        };
        foreach (var (name, isRevoked, reason, accept, want) in cases)
        {
            var (compact, vm) = await Issuer(false);
            if (isRevoked) vm["revoked"] = revoked;
            if (reason != "") vm["revocationReason"] = reason;
            var e = await Record.ExceptionAsync(() => VerifyWith(ResolverFor(vm, accept), compact));
            if (want == null) Assert.True(e == null, $"{name}: {e}");
            else Assert.True(e is DigitalCredentialException { } d && d.Code == want, $"{name}: {e}");
        }
    }

    // A Status List Token whose iss is the DID is verified with the key the DID document lists, as a credential is.
    [Fact]
    public async Task StatusCheckerReadsAStatusListOfADidIssuer()
    {
        var (_, vm) = await Issuer(false);
        var key = EcKeys.PrivateKey(EcKeys.P256, [44]);
        var list = StatusList.New(16, 1);
        list.Set(3, 1);
        const string uri = "https://status.example/statuslists/1";
        var token = await list.IssueTokenAsync(
            new StatusListTokenClaims { Sub = uri, IssuedAt = DateTimeOffset.UtcNow, Expiry = DateTimeOffset.UtcNow.AddHours(1), Other = new Dictionary<string, object?> { ["iss"] = IssuerDid } },
            new IssuerSigningKey(JwsSigner.PrivateKey(key), EcKeys.PublicKeyOf(key), IssuerDid + "#key-1"));
        var client = new Stub(_ => Response(token, "application/statuslist+jwt")).Client;
        var checker = new StatusChecker(new StatusCheckerOptions { Issuers = ResolverFor(vm), HttpClient = client });
        Assert.Equal(1, await checker.GetStatusAsync(new StatusRef(uri, 3), IssuerDid));
        Assert.Equal(0, await checker.GetStatusAsync(new StatusRef(uri, 4), IssuerDid));

        var (_, other) = await Issuer(true);
        var wrong = new StatusChecker(new StatusCheckerOptions { Issuers = ResolverFor(other), HttpClient = client });
        await Assert.ThrowsAnyAsync<Exception>(() => wrong.GetStatusAsync(new StatusRef(uri, 3), IssuerDid));
    }
}
