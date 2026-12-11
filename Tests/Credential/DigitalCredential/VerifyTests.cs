using Org.BouncyCastle.Crypto.Parameters;
using Pila.CredentialSdk.DidComm.Credential.DigitalCredential;
using Pila.CredentialSdk.DidComm.Credential.Jose;
using Xunit;
using static Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential.Shared;
using Code = Pila.CredentialSdk.DidComm.Credential.DigitalCredential.DigitalCredentialCode;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential;

public class VerifyTests
{
    private static readonly long T = Now.ToUnixTimeSeconds();
    private static VerifyOptions Opts => new() { Now = Now };
    private static string Jwk1 => ToJson(Jwk.FromPublicKey(HolderPublic));
    private static string Cnf => $",\"cnf\":{{\"jwk\":{Jwk1}}}";
    private static string StatusJson(string idx, string uri = "https://status.example/1") =>
        $",\"status\":{{\"status_list\":{{\"idx\":{idx},\"uri\":\"{uri}\"}}}}";

    private static readonly Resolver Draft19Issuers = new(_ =>
    [
        new IssuerPublicKey("doc-signer-05-25-2022", Jwk.ToPublicKey(Obj(
            """{"kty":"EC","crv":"P-256","x":"b28d4MwZMjw8-00CG4xfnn9SLMVMM19SlqZpVb_uNtQ","y":"Xv5zWwuoaTgdS6hV43yI6gBwTnjukmFQQnJ_kCxzqk8"}"""))),
    ]);

    private static VerifyOptions Draft19 => new()
    {
        Audience = "https://example.com/verifier",
        Nonce = "1234567890",
        Now = DateTimeOffset.FromUnixTimeSeconds(1788209978),
    };

    [Fact] // DC-060, DC-075, DC-083, DC-110, DC-111
    public async Task Draft19Example()
    {
        var r = await Verify(Fixtures.Draft19Figure8, Draft19, Draft19Issuers);
        var figure9 = Obj("""
            {"iss":"https://example.com/issuer","iat":1683000000,"exp":1883000000,
             "vct":"https://credentials.example.com/identity_credential",
             "cnf":{"jwk":{"kty":"EC","crv":"P-256","x":"TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc","y":"ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"}},
             "is_over_65":true,"address":{"street_address":"123 Main St","locality":"Anytown","region":"Anystate","country":"US"}}
            """);
        Assert.Equal(ToJson(figure9), ToJson(r.Claims));
        Assert.True(r.KeyBound);
        Assert.Null(r.Status);
        Assert.False(r.StatusSkipped);
        Assert.Equal("https://example.com/issuer", r.Issuer);
        Assert.Equal("https://credentials.example.com/identity_credential", r.Vct);
        Assert.Null(r.AkaVcts);
        Assert.Equal("1234567890", r.KeyBindingClaims!["nonce"]);

        await Verify(Fixtures.Draft19Figure8, Draft19 with { AcceptedIssuers = ["https://other.example", "https://example.com/issuer"] }, Draft19Issuers);
        await Rejects(Code.KbUnexpected, Fixtures.Draft19Figure8, Draft19 with { KeyBinding = KeyBindingMode.NotRequired }, Draft19Issuers);
        var ignored = await Verify(Fixtures.Draft19Figure8,
            Draft19 with { KeyBinding = KeyBindingMode.NotRequired, IgnoreUncheckedKbJwt = true }, Draft19Issuers);
        Assert.False(ignored.KeyBound);
        Assert.Null(ignored.KeyBindingClaims);
        // Figure 10 has no kid and no cnf: the issuer's one key.
        var plain = await Verify(Fixtures.Draft19Figure10, Draft19, Draft19Issuers);
        Assert.False(plain.KeyBound);
    }

    [Fact] // DC-061
    public async Task Draft19ViaIssuerMetadata()
    {
        const string jwk = """{"kid":"doc-signer-05-25-2022","kty":"EC","crv":"P-256","x":"b28d4MwZMjw8-00CG4xfnn9SLMVMM19SlqZpVb_uNtQ","y":"Xv5zWwuoaTgdS6hV43yI6gBwTnjukmFQQnJ_kCxzqk8"}""";
        var stub = new Stub(_ => Response("""{"issuer":"https://example.com/issuer","jwks":{"keys":[""" + jwk + "]}}"));
        var r = await Verify(Fixtures.Draft19Figure8, Draft19, new IssuerMetadataResolver(new() { HttpClient = stub.Client }));
        Assert.True(r.KeyBound);
        Assert.Equal("https://example.com/.well-known/jwt-vc-issuer/issuer", Assert.Single(stub.Requests).RequestUri!.AbsoluteUri);
    }

    [Theory] // DC-063, DC-065, DC-070..072, DC-074, DC-090, DC-093, DC-099..101, DC-127, DC-129, DC-131
    [InlineData(""","aud":1""")]
    [InlineData(""","exp":"soon" """)]
    [InlineData(""","nbf":null""")]
    [InlineData(""","aka_vcts":["urn:example:pid"]""")]
    [InlineData(""","vct#integrity":1""")]
    [InlineData(""","vct#integrity":"junk" """)]
    [InlineData(""","status":1""")]
    [InlineData(""","status":{}""")]
    [InlineData(""","status":{"status_list":{"idx":1}}""")]
    [InlineData(""","status":{"status_list":{"idx":1,"uri":"not a uri"}}""")]
    [InlineData(""","status":{"status_list":1}""")]
    [InlineData(""","a":1,"a":2""")]
    public async Task MalformedClaims(string extra)
    {
        await Rejects(Code.Malformed, Token(Plain(extra)), Opts);
        await Rejects(Code.Malformed, Token(Plain(extra)), Opts with { SkipStatusCheck = true });
    }

    [Fact]
    public async Task MalformedStructure()
    {
        await Rejects(Code.Malformed, Token("""{"iss":"https://issuer.example"}"""), Opts);
        await Rejects(Code.Malformed, Token("""{"vct":""}"""), Opts);
        await Rejects(Code.Malformed, Token("""{"vct":1}"""), Opts);
        await Rejects(Code.Malformed, Token("""{"iss":1,"vct":"a"}"""), Opts);
        await Rejects(Code.Malformed, Token("""["a"]"""), Opts);
        await Rejects(Code.Malformed, Token(Plain(), header: """{"alg":"ES256","typ":"dc+sd-jwt","crit":["x"],"x":1}"""), Opts);
        await Rejects(Code.Malformed, Token(Plain(), header: """{"alg":"ES256","typ":"dc+sd-jwt","b64":true}"""), Opts);
        var asked = new Resolver(_ => []);
        await Rejects(Code.Malformed, Token("""{"iss":"https://é.example","vct":"a"}"""), Opts, asked);
        Assert.Empty(asked.Asked);
        // DC-064: the error text stays small.
        var key = new string('k', 30 << 10);
        var e = await Rejects(Code.Malformed, Token(Plain(), header: $"{{\"{key}\":1,\"{key}\":2}}"), Opts);
        Assert.True(e.Message.Length < 1024);
    }

    [Theory] // DC-063
    [InlineData("""{"alg":"ES256","typ":"vc+sd-jwt","kid":"k1"}""")]
    [InlineData("""{"alg":"ES256","typ":"JWT","kid":"k1"}""")]
    [InlineData("""{"alg":"ES256","kid":"k1"}""")]
    public Task TypInvalid(string header) => Rejects(Code.TypInvalid, Token(Plain(), header: header), Opts);

    [Fact] // DC-066..069
    public async Task SignatureAndAlg()
    {
        var good = Token(Plain());
        var parts = good.TrimEnd('~').Split('.');
        await Rejects(Code.AlgNotAllowed, $"{B64("""{"alg":"none","typ":"dc+sd-jwt","kid":"k1"}""")}.{parts[1]}.{parts[2]}~", Opts);
        await Rejects(Code.AlgNotAllowed, good, Opts with { AllowedAlgs = [Jws.ES256K] });
        await Rejects(Code.SignatureInvalid, $"{parts[0]}.{parts[1]}.{new string('A', 86)}~", Opts);
        await Rejects(Code.SignatureInvalid, Token(Plain(), key: HolderPrivate), Opts);
        // The signature is checked before the payload is decoded in full.
        await Rejects(Code.SignatureInvalid, Token(Plain(""","a":1,"a":2"""), key: HolderPrivate), Opts);
    }

    private sealed class Failing(Exception error) : IIssuerKeyResolver
    {
        public Task<IReadOnlyList<IssuerPublicKey>> GetKeysAsync(string iss, CancellationToken cancellationToken = default) => throw error;
    }

    [Fact] // DC-072..074, DC-076..082
    public async Task IssuerResolution()
    {
        var asked = new Resolver(_ => [new IssuerPublicKey("k1", IssuerPublic)]);
        foreach (var iss in new[] { "https:///x", "https:x" })
            await Verify(Token($"{{\"iss\":\"{iss}\",\"vct\":\"a\"}}"), Opts, asked);
        var none = await Verify(Token("""{"vct":"a"}"""), Opts, asked);
        Assert.Equal("", none.Issuer);
        Assert.Equal(["https:///x", "https:x", ""], asked.Asked);

        var token = Token(Plain());
        foreach (var other in new[] { Iss + "/", "https://ISSUER.example" })
        {
            var untouched = new Resolver(_ => []);
            await Rejects(Code.IssuerNotAccepted, token, Opts with { AcceptedIssuers = [other] }, untouched);
            Assert.Empty(untouched.Asked);
        }
        await Rejects(Code.IssuerNotAccepted, Token("""{"vct":"a"}"""), Opts with { AcceptedIssuers = [Iss] });

        var notSupported = new IssuerNotSupportedException("not mine");
        Assert.Same(notSupported, (await Rejects(Code.IssuerNotSupported, token, Opts, new Failing(notSupported))).InnerException);
        await Rejects(Code.IssuerKeyNotFound, token, Opts, new Failing(new NoUsableKeyException("none")));
        var down = new IOException("down");
        Assert.Same(down, (await Rejects(Code.IssuerKeyUnavailable, token, Opts, new Failing(down))).InnerException);
        // A timeout inside the resolver while the caller is not cancelled is a rejection.
        await Rejects(Code.IssuerKeyUnavailable, token, Opts, new Failing(new TaskCanceledException()));
        var bug = new JoseException(JoseError.InvalidArgument, "wiring");
        var policy = await Assert.ThrowsAsync<DcPolicyException>(() => Verify(token, Opts, new Failing(bug)));
        Assert.Null(policy.InnerException);
        await Rejects(Code.IssuerKeyNotFound, token, Opts,
            new Resolver(_ => [new IssuerPublicKey("k1", IssuerPublic), new IssuerPublicKey("k1", HolderPublic)]));
        await Rejects(Code.IssuerKeyNotFound, token, Opts, new Resolver(_ => []));

        var curve = Org.BouncyCastle.Asn1.Sec.SecNamedCurves.GetByName("secp384r1");
        var p384 = new ECPublicKeyParameters(curve.G, new ECDomainParameters(curve.Curve, curve.G, curve.N, curve.H));
        var e = await Assert.ThrowsAsync<DcPolicyException>(() => Verify(token, Opts, new Resolver(_ => [new IssuerPublicKey("k1", p384)])));
        IsJose(JoseError.UnsupportedKey, e);
    }

    [Fact] // DC-085, DC-086, DC-087
    public async Task Disclosures()
    {
        foreach (var name in new[] { "iss", "exp", "nbf", "vct", "status", "aka_vcts", "vct#integrity", "cnf" })
        {
            var d = B64($"[\"s\",\"{name}\",1]");
            var plain = name is "iss" ? "\"vct\":\"a\"" : name is "vct" ? $"\"iss\":\"{Iss}\"" : $"\"iss\":\"{Iss}\",\"vct\":\"a\"";
            await Rejects(Code.DisclosureInvalid, Token($"{{{plain},\"_sd\":[\"{Digest(d)}\"]}}", [d]), Opts);
        }
        var jwk = B64($"[\"s\",\"jwk\",{Jwk1}]");
        await Rejects(Code.DisclosureInvalid, Token(Plain($",\"cnf\":{{\"_sd\":[\"{Digest(jwk)}\"]}}"), [jwk]), Opts);
        var claim = B64("""["s","a",1]""");
        await Rejects(Code.DisclosureInvalid, Token(Plain(), [claim]), Opts);
        await Rejects(Code.DisclosureInvalid, Token(Plain($",\"_sd\":[\"{Digest(claim)}\",\"{Digest(claim)}\"]"), [claim]), Opts);
        await Rejects(Code.DisclosureInvalid, Token(Plain(""","_sd_alg":"sha-512" """)), Opts);
        var junk = B64("1");
        await Rejects(Code.DisclosureInvalid, Token(Plain($",\"_sd\":[\"{Digest(junk)}\"]"), [junk]), Opts);
    }

    [Fact] // DC-088, DC-089, DC-091, DC-092, DC-094, DC-095, DC-118
    public async Task TimeAndAudience()
    {
        await Rejects(Code.Expired, Token(Plain($",\"exp\":{T - 60}")), Opts);
        await Verify(Token(Plain($",\"exp\":{T - 30}")), Opts);
        await Rejects(Code.Expired, Token(Plain($",\"exp\":{T - 30}")), Opts with { ClockSkew = TimeSpan.Zero });
        await Rejects(Code.NotYetValid, Token(Plain($",\"nbf\":{T + 61}")), Opts);
        await Verify(Token(Plain($",\"nbf\":{T + 60}")), Opts);

        var aud = Token(Plain(""","aud":["x","me"]"""));
        await Rejects(Code.AudienceMismatch, aud, Opts);
        await Rejects(Code.AudienceMismatch, aud, Opts with { CredentialAudience = "other" });
        await Verify(aud, Opts with { CredentialAudience = "me" });

        // A future iat verifies unless the verifier asks (RFC 7519 §4.1.6 sets no rule); go main TestVerifyIATNotANumericDate.
        await Verify(Token(Plain($",\"iat\":{T + 1_000_000}")), Opts);
        foreach (var iat in new[] { "\"x\"", "\"1700000000\"", "true", "null", "{}", "[]", "1e400", "-5e999" })
            await Rejects(Code.Malformed, Token(Plain($",\"iat\":{iat}")), Opts);
        await Verify(Token(Plain(",\"iat\":-5")), Opts);
    }

    // go main TestVerifyFutureIAT: now is T, the skew 1 minute by default.
    [Fact]
    public async Task RejectFutureIat()
    {
        var reject = Opts with { RejectFutureIat = true };
        var noSkew = reject with { ClockSkew = TimeSpan.Zero };
        string Iat(long iat) => Token(Plain($",\"iat\":{iat}"));
        await Verify(Iat(T + 31536000), Opts);
        await Verify(Iat(T - 100000), reject);
        await Verify(Iat(T), reject);
        await Verify(Iat(T + 60), reject);
        await Rejects(Code.NotYetValid, Iat(T + 61), reject);
        await Rejects(Code.NotYetValid, Iat(T + 31536000), reject);
        await Verify(Iat(T), noSkew);
        await Rejects(Code.NotYetValid, Iat(T + 1), noSkew);
        await Rejects(Code.NotYetValid, Iat(long.MaxValue / 1000), reject);

        // A disclosed iat counts; a concealed one that stays hidden has nothing to compare.
        var concealed = (await Issue(Request(new() { ["iat"] = T + 61 }, Paths(P("iat"))))).Serialize();
        await Rejects(Code.NotYetValid, concealed, reject);
        await Verify(concealed.Split('~')[0] + "~", reject);
    }

    // go main TestVerifyIATCheckGetsIAT.
    [Fact]
    public async Task IatCheckGetsIat()
    {
        var issuedAt = DateTimeOffset.FromUnixTimeSeconds(T - 100);
        var concealed = (await Issue(Request(new() { ["iat"] = T - 100 }, Paths(P("iat"))))).Serialize();
        var cases = new (string Token, DateTimeOffset? Want)[]
        {
            (Token(Plain($",\"iat\":{T - 100}")), issuedAt),
            (Token(Plain()), null),
            (concealed, issuedAt),
            (concealed.Split('~')[0] + "~", null),
        };
        foreach (var (token, want) in cases)
        {
            var calls = 0;
            DateTimeOffset? got = default;
            await Verify(token, Opts with { IatCheck = (iat, _) => { calls++; got = iat; return Task.CompletedTask; } });
            Assert.Equal(1, calls);
            Assert.Equal(want, got);
        }
    }

    // go main TestVerifyIATCheckErrors: what the function throws decides the class of the error.
    [Fact]
    public async Task IatCheckErrors()
    {
        var token = Token(Plain($",\"iat\":{T - 100}"));
        const string Refused = "ISSUED_AFTER_ANCHOR";
        var chain = new IOException("the chain did not answer");
        VerifyOptions Throws(Exception e) => Opts with { IatCheck = (_, _) => throw e };

        await Verify(token, Opts with { IatCheck = (_, _) => Task.CompletedTask });
        var refused = await Assert.ThrowsAsync<DigitalCredentialException>(() => Verify(token, Throws(new DigitalCredentialException(Refused, "no"))));
        Assert.Equal(Refused, refused.Code);
        var wrapped = new InvalidOperationException("rule", new DigitalCredentialException(Refused, "no"));
        Assert.Equal(Refused, (await Assert.ThrowsAsync<DigitalCredentialException>(() => Verify(token, Throws(wrapped)))).Code);
        var failed = await Rejects(Code.IatCheckFailed, token, Throws(chain));
        Assert.Same(chain, failed.InnerException);
        // An async failure counts the same.
        await Rejects(Code.IatCheckFailed, token, Opts with { IatCheck = async (_, _) => { await Task.Yield(); throw chain; } });

        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        Task Run(Exception e) => DcCredential.Parse(token).VerifyAsync(Issuers, Throws(e), cancelled.Token);
        Assert.Equal(Refused, (await Assert.ThrowsAsync<DigitalCredentialException>(() => Run(new DigitalCredentialException(Refused, "no")))).Code);
        var ended = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Run(chain));
        Assert.Same(chain, ended.InnerException);
    }

    // go main TestVerifyIATCheckOrder: nothing the token settles reaches the function, and a refusal costs no status fetch.
    [Fact]
    public async Task IatCheckOrder()
    {
        var calls = 0;
        var status = new Status(_ => 0);
        var options = Opts with
        {
            StatusChecker = status,
            IatCheck = (_, _) => { calls++; throw new DigitalCredentialException("ISSUED_AFTER_ANCHOR", "no"); },
        };
        await Rejects(Code.Expired, Token(Plain($",\"exp\":{T - 1000}")), options);
        Assert.Equal(0, calls);
        await Rejects("ISSUED_AFTER_ANCHOR", Token(Plain(StatusJson("0"))), options);
        Assert.Equal(1, calls);
        Assert.Empty(status.Asked);
    }

    [Fact] // DC-102..105
    public async Task AcceptedTypes()
    {
        var token = Token(Plain(""","aka_vcts":["urn:alias"]"""));
        await Verify(token, Opts with { AcceptedVcts = [Vct] });
        await Verify(token, Opts with { AcceptedVcts = ["urn:alias"] });
        await Rejects(Code.VctNotAccepted, token, Opts with { AcceptedVcts = [Vct.ToUpperInvariant()] });

        var types = TypeMetadataResolvers.Static(
            """{"vct":"urn:example:pid","extends":"urn:parent"}"""u8.ToArray(), """{"vct":"urn:parent"}"""u8.ToArray());
        await Rejects(Code.VctNotAccepted, token, Opts with { AcceptedVcts = ["urn:parent"], TypeMetadata = types });
        var r = await Verify(token, Opts with { AcceptedVcts = ["urn:parent"], TypeMetadata = types, ExtendedVctMatch = true });
        Assert.Equal([Vct, "urn:parent"], r.TypeMetadata!.Chain);
        var missing = TypeMetadataResolvers.Static("""{"vct":"urn:other"}"""u8.ToArray());
        var optional = Opts with { OptionalTypeMetadata = missing, ExtendedVctMatch = true };
        await Verify(token, optional with { AcceptedVcts = ["urn:alias"] });
        await Rejects(Code.VctNotAccepted, token, optional with { AcceptedVcts = ["urn:parent"] });
    }

    private static string Kb(string sdJwt, string payload, string header = """{"alg":"ES256","typ":"kb+jwt"}""") =>
        sdJwt + Token(payload, header: header, key: HolderPrivate).TrimEnd('~');

    private static string KbPayload(string sdJwt, long iat, string aud = "\"" + Aud + "\"", string nonce = Nonce) =>
        $"{{\"iat\":{iat},\"aud\":{aud},\"nonce\":\"{nonce}\",\"sd_hash\":\"{KeyBinding.SdHash(sdJwt)}\"}}";

    [Fact] // DC-106..109, DC-112..117, DC-119..121
    public async Task KeyBindingPolicy()
    {
        var sd = Token(Plain(Cnf));
        var bound = Kb(sd, KbPayload(sd, T));
        Assert.True((await Verify(bound, Bound)).KeyBound);
        await Rejects(Code.KbMissing, sd, Bound);
        await Rejects(Code.KbMissing, sd, Bound with { KeyBinding = KeyBindingMode.Required });
        await Rejects(Code.KbUnsupported, Token(Plain()), Bound with { KeyBinding = KeyBindingMode.Required });
        var none = await Verify(Token(Plain()), Opts);
        Assert.False(none.KeyBound);
        var noCnf = Token(Plain());
        await Rejects(Code.KbUnexpected, Kb(noCnf, KbPayload(noCnf, T)), Bound);
        var kid = await Rejects(Code.KbUnsupported, Token(Plain(""","cnf":{"kid":"a"}""")), Bound);
        Assert.IsType<KeyBindingUnsupportedException>(kid.InnerException);
        await Rejects(Code.Malformed, Token(Plain($",\"cnf\":{{\"jwk\":{Jwk1},\"jku\":\"https://a.example\"}}")), Bound);
        await Assert.ThrowsAsync<DcPolicyException>(() => Verify(bound, Opts));
        await Assert.ThrowsAsync<DcPolicyException>(() => Verify(bound, Opts with { Audience = Aud }));

        await Rejects(Code.KbInvalid, Kb(sd, KbPayload(sd, T), """{"alg":"ES256K","typ":"kb+jwt"}"""), Bound with { AllowedAlgs = [Jws.ES256] });
        await Rejects(Code.KbInvalid, Kb(sd, KbPayload(sd, T - 7 * 60)), Bound);
        await Verify(Kb(sd, KbPayload(sd, T - 7 * 60)), Bound with { MaxKbAge = TimeSpan.FromMinutes(10) });
        await Rejects(Code.KbInvalid, Kb(sd, KbPayload(sd, T - 121)), Bound with { MaxKbAge = TimeSpan.FromMinutes(1) });
        await Rejects(Code.KbInvalid, Kb(sd, KbPayload(sd, T + 1)), Bound with { ClockSkew = TimeSpan.Zero });
        await Rejects(Code.KbAudienceMismatch, bound, Bound with { Audience = "other" });
        await Rejects(Code.KbNonceMismatch, bound, Bound with { Nonce = "other" });
        await Rejects(Code.KbInvalid, Kb(sd, KbPayload(sd, T, $"[\"{Aud}\"]")), Bound);

        var claim = B64("""["s","a",1]""");
        var withDisclosure = Token(Plain($",\"_sd\":[\"{Digest(claim)}\"]{Cnf}"), [claim]);
        var signed = Kb(withDisclosure, KbPayload(withDisclosure, T));
        await Rejects(Code.KbSdHashMismatch, signed.Replace(claim + "~", ""), Bound);
    }

    [Fact] // DC-122..126, DC-128, DC-133..135
    public async Task StatusPolicy()
    {
        var token = Token(Plain(StatusJson("7")));
        foreach (var (value, code) in new (byte, string)[] { (1, Code.Revoked), (2, Code.Suspended), (3, Code.StatusNotAccepted) })
            await Rejects(code, token, Opts with { StatusChecker = new Status(_ => value) });
        var accepted = await Verify(token, Opts with { StatusChecker = new Status(_ => 2), AcceptedStatus = [0, 2] });
        Assert.Equal((byte?)2, accepted.Status);
        var skipped = await Verify(token, Opts with { SkipStatusCheck = true });
        Assert.True(skipped.StatusSkipped);
        Assert.Null(skipped.Status);
        var none = await Verify(Token(Plain()), Opts);
        Assert.False(none.StatusSkipped);
        Assert.Null(none.Status);
        await Assert.ThrowsAsync<DcPolicyException>(() => Verify(token, Opts));
        await Rejects(Code.StatusUnavailable, Token(Plain(""","status":{"other":{}}""")), Opts);

        var down = new IOException("down");
        var failing = new Status(_ => throw down);
        Assert.Same(down, (await Rejects(Code.StatusUnavailable, token, Opts with { StatusChecker = failing })).InnerException);
        var oob = new Status(_ => throw new StatusListException(StatusListError.IndexOutOfBounds, "x"));
        await Rejects(Code.Malformed, token, Opts with { StatusChecker = oob });
        var bug = new Status(_ => throw new JoseException(JoseError.InvalidArgument, "wiring"));
        var e = await Assert.ThrowsAsync<DcPolicyException>(() => Verify(token, Opts with { StatusChecker = bug }));
        Assert.Null(e.InnerException);
        var badKey = new Status(_ => throw new JoseException(JoseError.InvalidArgument, "x", new JoseException(JoseError.BadKey, "y")));
        e = await Assert.ThrowsAsync<DcPolicyException>(() => Verify(token, Opts with { StatusChecker = badKey }));
        IsJose(JoseError.BadKey, e);
        Assert.Equal(JoseError.BadKey, Assert.IsType<JoseException>(e.InnerException).Code);
    }

    [Theory] // DC-130
    [InlineData("1.0", 1L)]
    [InlineData("1e3", 1000L)]
    [InlineData("1E+3", 1000L)]
    [InlineData("10e-1", 1L)]
    [InlineData("1.5e1", 15L)]
    [InlineData("-0", 0L)]
    [InlineData("-0.0", 0L)]
    [InlineData("0e5", 0L)]
    [InlineData("9007199254740993", 9007199254740993L)]
    [InlineData("9223372036854775807", long.MaxValue)]
    public async Task StatusIndexReadByValue(string idx, long want)
    {
        var checker = new Status(_ => 0);
        var r = await Verify(Token(Plain(StatusJson(idx))), Opts with { StatusChecker = checker });
        Assert.Equal(want, Assert.Single(checker.Asked).Index);
        Assert.Contains($"\"idx\":{idx},", ToJson(r.Claims["status"]));
    }

    [Theory] // DC-131
    [InlineData("1.5")]
    [InlineData("-1")]
    [InlineData("1e-1")]
    [InlineData("-10e-1")]
    [InlineData("1.00000000000000000001")]
    [InlineData("\"1\"")]
    [InlineData("null")]
    public async Task StatusIndexNotAnInteger(string idx)
    {
        var checker = new Status(_ => 0);
        await Rejects(Code.Malformed, Token(Plain(StatusJson(idx))), Opts with { StatusChecker = checker });
        Assert.Empty(checker.Asked);
    }

    [Theory] // DC-132
    [InlineData("1e400")]
    [InlineData("9223372036854775808")]
    public async Task StatusIndexPastEveryList(string idx)
    {
        var token = Token(Plain(StatusJson(idx)));
        var e = await Rejects(Code.Malformed, token, Opts with { StatusChecker = new Status(_ => 0) });
        Assert.Equal(StatusListError.IndexOutOfBounds, Assert.IsType<StatusListException>(e.InnerException).Kind);
        Assert.True((await Verify(token, Opts with { SkipStatusCheck = true })).StatusSkipped);
    }

    private sealed class Cancelling(CancellationTokenSource source, Exception error) : IIssuerKeyResolver, IStatusChecker, ITypeMetadataResolver
    {
        private Exception Fail()
        {
            source.Cancel();
            return error;
        }

        public Task<IReadOnlyList<IssuerPublicKey>> GetKeysAsync(string iss, CancellationToken cancellationToken = default) => throw Fail();
        public Task<byte> GetStatusAsync(StatusRef reference, string iss, CancellationToken cancellationToken = default) => throw Fail();
        public Task<byte[]> GetMetadataAsync(TypeMetadataRef reference, CancellationToken cancellationToken = default) => throw Fail();
    }

    [Fact] // DC-078, DC-134, DC-140
    public async Task Cancellation()
    {
        var c = DcCredential.Parse(Token(Plain(StatusJson("7"))));
        var cause = new IOException("down");
        async Task Cancelled(Func<Cancelling, VerifyOptions, (IIssuerKeyResolver, VerifyOptions)> wire, Exception error)
        {
            using var source = new CancellationTokenSource();
            var (issuers, options) = wire(new Cancelling(source, error), Opts);
            await c.VerifyAsync(issuers, options, source.Token);
        }
        foreach (var wire in new Func<Cancelling, VerifyOptions, (IIssuerKeyResolver, VerifyOptions)>[]
        {
            (d, o) => (d, o),
            (d, o) => (Issuers, o with { StatusChecker = d }),
            (d, o) => (Issuers, o with { TypeMetadata = d, SkipStatusCheck = true }),
        })
        {
            var e = await Assert.ThrowsAsync<OperationCanceledException>(() => Cancelled(wire, cause));
            Assert.Same(cause, e.InnerException);
        }
        // Definite answers win over cancellation.
        var noKey = await Assert.ThrowsAsync<DigitalCredentialException>(() => Cancelled((d, o) => (d, o), new NoUsableKeyException("x")));
        Assert.Equal(Code.IssuerKeyNotFound, noKey.Code);
        var oob = await Assert.ThrowsAsync<DigitalCredentialException>(() => Cancelled(
            (d, o) => (Issuers, o with { StatusChecker = d }), new StatusListException(StatusListError.IndexOutOfBounds, "x")));
        Assert.Equal(Code.Malformed, oob.Code);
    }

    public static TheoryData<string, VerifyOptions> BadOptions()
    {
        var types = TypeMetadataResolvers.Static("""{"vct":"a"}"""u8.ToArray());
        var o = new VerifyOptions();
        return new TheoryData<string, VerifyOptions>
        {
            { "DC-142", o with { StatusChecker = new Status(_ => 0), SkipStatusCheck = true } },
            { "DC-144 status", o with { AcceptedStatus = [] } },
            { "DC-144 issuers", o with { AcceptedIssuers = [] } },
            { "DC-144 algs", o with { AllowedAlgs = [] } },
            { "DC-144 empty issuer", o with { AcceptedIssuers = [""] } },
            { "DC-146 mode", o with { KeyBinding = (KeyBindingMode)7 } },
            { "DC-146 age", o with { MaxKbAge = TimeSpan.Zero } },
            { "DC-146 skew", o with { ClockSkew = TimeSpan.FromSeconds(-1) } },
            { "DC-146 now", o with { Now = default(DateTimeOffset) } },
            { "DC-147", o with { KeyBinding = KeyBindingMode.Required, Audience = Aud } },
            { "DC-149 vcts", o with { AcceptedVcts = [] } },
            { "DC-149 extended without list", o with { ExtendedVctMatch = true, TypeMetadata = types } },
            { "DC-149 extended without metadata", o with { ExtendedVctMatch = true, AcceptedVcts = ["a"] } },
            { "DC-149 all disclosures", o with { AllDisclosures = true } },
            { "DC-149 both", o with { TypeMetadata = types, OptionalTypeMetadata = types } },
            { "DC-150", o with { AcceptedVcts = ["a", ""] } },
        };
    }

    [Theory] // DC-141..150: before the token is read
    [MemberData(nameof(BadOptions))]
    public async Task OptionValidation(string name, VerifyOptions options)
    {
        var e = await Assert.ThrowsAnyAsync<Exception>(() => DcCredential.Parse("x.y.z~").VerifyAsync(Issuers, options));
        Assert.True(e is DcPolicyException, name + ": " + e.Message);
    }

    [Fact] // DC-143, DC-145
    public async Task NullResolverAndUnsupportedAlg()
    {
        var c = DcCredential.Parse("x.y.z~");
        await Assert.ThrowsAsync<DcPolicyException>(() => c.VerifyAsync(null!));
        var e = await Assert.ThrowsAsync<DcPolicyException>(() => c.VerifyAsync(Issuers, new VerifyOptions { AllowedAlgs = ["RS256"] }));
        IsJose(JoseError.UnsupportedAlg, e);
    }

    // ---- Type Metadata ------------------------------------------------------

    private static ITypeMetadataResolver Types(string claims) =>
        TypeMetadataResolvers.Static(System.Text.Encoding.UTF8.GetBytes($"{{\"vct\":\"{Vct}\",\"claims\":{claims}}}"));

    private sealed class FailingTypes(Exception error) : ITypeMetadataResolver
    {
        public Task<byte[]> GetMetadataAsync(TypeMetadataRef reference, CancellationToken cancellationToken = default) => throw error;
    }

    [Fact] // DC-152..160
    public async Task TypeMetadataDuringVerify()
    {
        var claim = B64("""["s","a",1]""");
        var disclosed = Token(Plain($",\"_sd\":[\"{Digest(claim)}\"]"), [claim]);
        var never = Types("""[{"path":["a"],"sd":"never"}]""");
        await Rejects(Code.TypeMetadataViolated, disclosed, Opts with { TypeMetadata = never });
        await Rejects(Code.TypeMetadataViolated, disclosed, Opts with { OptionalTypeMetadata = never });

        var hidden = Token(Plain($",\"_sd\":[\"{Digest(claim)}\"]"));
        var mandatory = Types("""[{"path":["a"],"mandatory":true}]""");
        var r = await Verify(hidden, Opts with { TypeMetadata = mandatory });
        Assert.Equal(Vct, r.TypeMetadata!.Vct);
        await Rejects(Code.TypeMetadataViolated, hidden, Opts with { TypeMetadata = mandatory, AllDisclosures = true });

        var sd = Token(Plain(Cnf));
        await Assert.ThrowsAsync<DcPolicyException>(() =>
            Verify(Kb(sd, KbPayload(sd, T)), Bound with { TypeMetadata = mandatory, AllDisclosures = true }));

        var broken = Types("""[{"path":[]}]""");
        await Rejects(Code.TypeMetadataInvalid, disclosed, Opts with { TypeMetadata = broken });
        await Rejects(Code.TypeMetadataInvalid, disclosed, Opts with { OptionalTypeMetadata = broken });

        var missing = TypeMetadataResolvers.Static("""{"vct":"urn:other"}"""u8.ToArray());
        await Rejects(Code.TypeMetadataNotFound, disclosed, Opts with { TypeMetadata = missing });
        var skipped = await Verify(disclosed, Opts with { OptionalTypeMetadata = missing });
        Assert.Null(skipped.TypeMetadata);
        Assert.Equal(TypeMetadataError.NotFound, Assert.IsType<TypeMetadataException>(skipped.TypeMetadataSkipped).Kind);

        var down = new IOException("down");
        var e = await Rejects(Code.TypeMetadataUnavailable, disclosed, Opts with { TypeMetadata = new FailingTypes(down) });
        Assert.Same(down, e.InnerException);
        Assert.Same(down, (await Verify(disclosed, Opts with { OptionalTypeMetadata = new FailingTypes(down) })).TypeMetadataSkipped);

        var integrity = Token(Plain($",\"vct#integrity\":\"{TypeMetadataIntegrity.Create([1])}\""));
        await Rejects(Code.TypeMetadataInvalid, integrity, Opts with { TypeMetadata = mandatory });
        var empty = Token(Plain(""","a":1,"vct#integrity":"" """));
        await Rejects(Code.TypeMetadataInvalid, empty, Opts with { TypeMetadata = mandatory });
        Assert.NotNull((await Verify(empty, Opts with { OptionalTypeMetadata = mandatory })).TypeMetadataSkipped);

        // The work limit: many claims over a long array, or a very long key.
        var long64K = new string('k', 64 << 10);
        var many = Types("[" + string.Join(",", Enumerable.Repeat("""{"path":["list",null]}""", 600)) + "]");
        var list = Token(Plain(",\"list\":[" + string.Join(",", Enumerable.Repeat("1", 2000)) + "]"));
        var over = await Rejects(Code.TypeMetadataInvalid, list, Opts with { TypeMetadata = many });
        Assert.Equal(TypeMetadataError.Claims, Assert.IsType<TypeMetadataException>(over.InnerException).Kind);
        await Rejects(Code.TypeMetadataInvalid, list, Opts with { OptionalTypeMetadata = many });
        var keys = Types($"[{{\"path\":[\"list\",null,\"{long64K}\"]}}]");
        var objects = Token(Plain(",\"list\":[" + string.Join(",", Enumerable.Repeat("{}", 2000)) + "]"));
        await Rejects(Code.TypeMetadataInvalid, objects, Opts with { TypeMetadata = keys });
    }
}
