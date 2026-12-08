using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Newtonsoft.Json.Linq;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Math;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.Dto;
using Pila.CredentialSdk.DidComm.Credential.Common.JsonMap;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Xunit;
using static Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;
using static Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs.GoProofFixtures;
using Sd = Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.EcdsaSd;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs;

/// <summary>Module 4 behaviour cases (DI-xxx) that need no Go vector.</summary>
public class JsonMapBehaviourTests
{
    private const string P256Vm = Issuer + "#p256";
    private const string SecpVm = Issuer + "#secp";
    private const string V2 = "https://www.w3.org/ns/credentials/v2";
    private const string Di = "https://w3id.org/security/data-integrity/v2";
    private const string SecpContext = "https://w3id.org/security/suites/secp256k1-2019/v1";

    private static JsonMap Doc(string context = "\"https://www.w3.org/ns/credentials/v2\"") => Parse(
        $$"""{"@context":{{context}},"type":"VerifiableCredential","issuer":"did:example:issuer","credentialSubject":{"id":"did:example:s"} }""");

    private static string Json(object o) => JsonSerializer.Serialize(o);

    private static bool Verifies(JsonMap map, IDidDocumentResolver? resolver = null)
    {
        try { return map.VerifyProof(resolver ?? Resolver()); }
        catch (Exception e) when (e is InvalidOperationException or NotSupportedException or FormatException or ArgumentException)
        {
            return false;
        }
    }

    private static JsonMap Edit(JsonMap map, Action<JsonObject> edit)
    {
        var node = JsonNode.Parse(map.ToJSON())!.AsObject();
        edit(node);
        return Parse(node.ToJsonString());
    }

    private static void Rejects(JsonMap map, string message)
    {
        var e = Record.Exception(() => map.VerifyProof(Resolver()));
        Assert.NotNull(e);
        Assert.Contains(message, e!.Message, StringComparison.OrdinalIgnoreCase);
    }

    // DI-001, 005, 006, 018
    [Fact]
    public void Signing_WritesTheWireShape_AndAppendsToAProofSet()
    {
        var map = Doc();
        map.AddECDSAProof(P256Hex, P256Vm, "assertionMethod", "");
        var first = Json(map["proof"]);
        var proof = JsonDocument.Parse(first).RootElement;
        Assert.Equal(JsonValueKind.Object, proof.ValueKind);
        Assert.Equal(new[] { "created", "cryptosuite", "proofPurpose", "proofValue", "type", "verificationMethod" },
            proof.EnumerateObject().Select(p => p.Name).Order());
        Assert.Matches(@"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$", proof.GetProperty("created").GetString()!);
        Assert.StartsWith("z", proof.GetProperty("proofValue").GetString()!);

        map.AddECDSAProof(P256Hex, P256Vm, "assertionMethod", "", null, "c", "d");
        var set = JsonSerializer.SerializeToElement(map["proof"]);
        Assert.Equal(2, set.GetArrayLength());
        Assert.Equal(first, set[0].GetRawText());
        Assert.Equal("d", set[1].GetProperty("domain").GetString());
        Assert.True(Verifies(map));
    }

    // DI-009 to 012
    [Theory]
    [InlineData(null, "[\"" + Di + "\"]")]
    [InlineData("null", "[\"" + Di + "\"]")]
    [InlineData("\"" + V2 + "\"", "\"" + V2 + "\"")]
    [InlineData("[\"https://w3id.org/security/data-integrity/v2\"]", "[\"" + Di + "\"]")]
    [InlineData("\"https://www.w3.org/2018/credentials/v1\"", "[\"https://www.w3.org/2018/credentials/v1\",\"" + Di + "\"]")]
    [InlineData("[]", "[\"" + Di + "\"]")]
    [InlineData("{\"x\":\"urn:x:x\"}", "[{\"x\":\"urn:x:x\"},\"" + Di + "\"]")]
    public void Signing_CompletesTheContextOnce(string? context, string want)
    {
        var map = Parse("{\"@id\":\"urn:a:b\",\"http://e.org/p\":\"v\"}");
        if (context != null) map["@context"] = JsonDocument.Parse(context).RootElement.Clone();
        map.AddECDSAProof(P256Hex, P256Vm, "assertionMethod", "");
        Assert.Equal(want, Json(map["@context"]));
        map.AddECDSAProof(P256Hex, P256Vm, "assertionMethod", "");
        Assert.Equal(want, Json(map["@context"]));
    }

    // DI-007
    [Fact]
    public void ProofConfiguration_NeedsAContext()
    {
        var map = Parse("{\"id\":\"urn:a:b\"}");
        Assert.Throws<InvalidOperationException>(() => map.ProofHashData(new byte[32], new Proof { Type = "DataIntegrityProof" }));
        // DI-049
        Assert.Throws<ArgumentException>(() => Doc().ProofHashData(new byte[31], new Proof()));
    }

    // DI-013 to 016
    [Fact]
    public void Signing_FailureLeavesTheDocumentUntouched()
    {
        var v1 = "\"https://www.w3.org/2018/credentials/v1\"";
        var before = Json(Doc(v1));
        var otherKey = P256Signer.PublicFromPrivate("01");
        foreach (var sign in new Action<JsonMap>[]
        {
            m => m.AddECDSAProof(_ => new byte[65], P256Vm, "assertionMethod"),
            m => m.AddECDSAProof(_ => new byte[96], P256Vm, "assertionMethod"),
            m => m.AddECDSAProof(P256Hex, P256Vm, "assertionMethod", "", otherKey),
            m => m.AddECDSAProof(_ => throw new InvalidOperationException("hsm down"), P256Vm, "assertionMethod"),
            m => m.AddECDSAProof(P256Hex, "", "assertionMethod", ""),
            m => m.AddECDSAProof(P256Hex, P256Vm, "", ""),
            m => m.AddEcdsaSecp256k1Proof(_ => new byte[63], SecpVm, "assertionMethod"),
            m => m.AddEcdsaSdBaseProof(P256Hex, P256Vm, "assertionMethod", ["/missing"]),
            m => m.AddEcdsaSdBaseProof(P256Hex, P256Vm, "assertionMethod", [], otherKey),
        })
        {
            var map = Doc(v1);
            Assert.ThrowsAny<Exception>(() => sign(map));
            Assert.Equal(before, Json(map));
        }
    }

    // DI-026, 027, 028, 029
    [Fact]
    public void EcdsaRdfc_ProofValueForms()
    {
        var signed = Map("rdfc");
        foreach (var bad in new[] { "z0OIl", "z", "z2g", "abc", "00" })
        {
            Assert.False(Verifies(Edit(signed, d => d["proof"]!["proofValue"] = bad)));
        }
        Rejects(Edit(signed, d => d["proof"]!["verificationMethod"] = SecpVm), "P-256 only");

        var n = SecNamedCurves.GetByName("secp256r1").N;
        var highS = Doc();
        highS.AddECDSAProof(d =>
        {
            var sig = P256Signer.Sign(d, P256Hex);
            var s = n.Subtract(new BigInteger(1, sig, 32, 32)).ToByteArrayUnsigned();
            Array.Clear(sig, 32, 32);
            s.CopyTo(sig, 64 - s.Length);
            return sig;
        }, P256Vm, "assertionMethod");
        Assert.True(Verifies(highS));

        // The legacy hex form covers the body only: proof options can change.
        Assert.True(Verifies(Edit(Map("legacyP256"), d => d["proof"]!["challenge"] = "anything")));
    }

    // DI-031 to 034, 037 to 040, 043
    [Fact]
    public void Dispatch()
    {
        var set = Map("proofSet");
        Assert.Equal(3, set.Proofs().Count);
        var broken = Edit(set, d => d["proof"]![1]!["jws"] = d["proof"]![2]!["jws"]!.GetValue<string>());
        Assert.False(Verifies(broken));
        Assert.True(broken.VerifyProof(Resolver(), P256Vm));
        Assert.Throws<InvalidOperationException>(() => set.VerifyProof(Resolver(), Issuer + "#nope"));

        Rejects(Doc(), "credential has no proof");
        Rejects(Edit(Doc(), d => d["proof"] = new JsonArray("x")), "invalid proof format");
        Assert.Throws<ArgumentNullException>(() => set.VerifyProof((IDidDocumentResolver)null!));
        var rdfc = Map("rdfc");
        Rejects(Edit(rdfc, d => d["proof"]!["type"] = "Ed25519Signature2020"), "unsupported proof type");
        Rejects(Edit(rdfc, d => d["proof"]!["cryptosuite"] = "eddsa-rdfc-2022"), "unsupported proof type");
        Rejects(Edit(rdfc, d => d["proof"]!["type"] = "EcdsaSecp256k1VerificationKey2019"), "unsupported proof type");
        Rejects(Edit(rdfc, d => d["proof"]!["verificationMethod"] = "02" + new string('a', 64)), "not a DID URL");
        // DI-040: jws stripped, attacker's hex proofValue and key added
        var downgraded = Edit(Map("secp"), d =>
        {
            var p = d["proof"]!.AsObject();
            p.Remove("jws");
            p["proofValue"] = new string('1', 128);
            p["verificationMethod"] = "02" + new string('a', 64);
        });
        Rejects(downgraded, "not a DID URL");

        Assert.True(rdfc.HasMultibaseProof());
        Assert.True(Map("sdBase").HasMultibaseProof());
        Assert.False(Map("legacyP256").HasMultibaseProof());
        Assert.False(Map("secp").HasMultibaseProof());
        Assert.False(Doc().HasMultibaseProof());
        Assert.True(set.HasMultibaseProof());
    }

    // DI-041, 042
    [Fact]
    public void DidFromFieldAndSignerDid()
    {
        Assert.Equal("did:a:b", JsonMap.DidFromField("did:a:b"));
        Assert.Equal("did:a:b", JsonMap.DidFromField(JsonDocument.Parse("{\"id\":\"did:a:b\"}").RootElement));
        Assert.Equal("did:a:b", JsonMap.DidFromField(new Dictionary<string, object> { ["id"] = "did:a:b" }));
        foreach (var none in new object?[] { null, "", 5, new Dictionary<string, object>(), new Dictionary<string, object> { ["id"] = 5 } })
        {
            Assert.Null(JsonMap.DidFromField(none));
        }
        Assert.Equal(Issuer, Doc().SignerDid(new Proof { VerificationMethod = Issuer }));
        Assert.Equal(Issuer, Map("jwtProof64kid").SignerDid(Map("jwtProof64kid").Proofs()[0]));
    }

    // DI-044 to 048, 050
    [Fact]
    public void ExternalSigning()
    {
        var map = Doc();
        var before = Json(map);
        var proof = new Proof
        {
            Type = "DataIntegrityProof", Cryptosuite = "ecdsa-rdfc-2019", Created = "2024-01-01T00:00:00Z",
            VerificationMethod = P256Vm, ProofPurpose = "assertionMethod", Signature = new byte[] { 1 },
        };
        var hashData = map.CreateProofSigning(map.GetDocumentDigest(), proof);
        Assert.Equal(64, hashData.Length);
        var signature = P256Signer.Sign(System.Security.Cryptography.SHA256.HashData(hashData), P256Hex);
        proof.ProofValue = Pila.CredentialSdk.DidComm.Credential.Common.Util.Multibase.EncodeBase58Btc(signature);
        map.VerifyDetachedProof(Resolver(), proof);
        Assert.Equal(before, Json(map));

        proof.Created = "2024-01-02T00:00:00Z";
        Assert.Throws<InvalidOperationException>(() => map.VerifyDetachedProof(Resolver(), proof));
        Assert.Throws<InvalidOperationException>(() => map.VerifyDetachedProof(Resolver(), new Proof { Type = "EcdsaSecp256k1Signature2019" }));
        Assert.Throws<ArgumentNullException>(() => map.VerifyDetachedProof(Resolver(), null!));
        Assert.Throws<ArgumentNullException>(() => map.VerifyDetachedProof(null!, proof));

        proof.ProofValue = "zNotChecked";
        map.AddCustomProof(proof);
        // DI-051
        Assert.DoesNotContain("ignature\"", Json(map["proof"]));
    }

    // DI-052 to 056
    [Fact]
    public void ProofObject_RoundTripsEveryMember()
    {
        var raw = """
        {"type":"DataIntegrityProof","id":"urn:p","created":5,"expires":"e","verificationMethod":"did:a:b#k",
         "proofPurpose":"assertionMethod","cryptosuite":"c","challenge":"ch","domain":["only"],"nonce":"n",
         "previousProof":["a","b"],"proofValue":"zv","jws":"j","unknown":{"k":[1,null]},"disclosures":["d"]}
        """;
        var parsed = JsonMap.ParseRawToProof(JsonDocument.Parse(raw).RootElement);
        Assert.Equal("only", parsed.Domain);
        Assert.Equal("ch", parsed.Challenge);
        Assert.Null(parsed.Disclosures);
        Assert.True(parsed.Domains().Contains("only"));
        var two = JsonMap.ParseRawToProof(JsonDocument.Parse("""{"domain":["a","b"]}""").RootElement);
        Assert.True(two.Domains().Contains("b"));
        Assert.False(two.Domains().Contains("c"));
        var map = new JsonMap();
        map.AddCustomProof(parsed);
        var want = JObject.Parse(raw);
        want["domain"] = "only";
        Assert.True(JToken.DeepEquals(want, JObject.Parse(Json(map["proof"]))), Json(map["proof"]));

        var nulls = JsonMap.ParseRawToProof(JsonDocument.Parse(
            """{"type":"T","previousProof":null,"domain":[],"challenge":"","nonce":null,"x":null}""").RootElement);
        map = new JsonMap();
        map.AddCustomProof(nulls);
        Assert.Equal("""{"x":null,"type":"T"}""", Json(map["proof"]));

        // A typed value wins over a same-named additional property.
        var typed = new Proof { Type = "T", Extra = new Dictionary<string, object>() };
        typed.Extra["type"] = "other";
        map = new JsonMap();
        map.AddCustomProof(typed);
        Assert.Equal("""{"type":"T"}""", Json(map["proof"]));
    }

    // DI-057 to 066
    [Theory]
    [InlineData("assertionMethod", "#k", null, null, "2024-01-01T00:00:00Z", true)]
    [InlineData("assertionMethod", "did:a:b#k", null, null, "2024-01-01T00:00:00Z", true)]
    [InlineData("authentication", "#k", null, null, "2024-01-01T00:00:00Z", false)]
    [InlineData("keyAgreement", "#k", null, null, "2024-01-01T00:00:00Z", false)]
    [InlineData("assertionMethod", "#k", "2024-06-01T00:00:00Z", null, "2024-07-01T00:00:00Z", false)]
    [InlineData("assertionMethod", "#k", "2024-06-01T00:00:00Z", null, "2024-05-01T00:00:00Z", true)]
    [InlineData("assertionMethod", "#k", "2024-06-01T00:00:00Z", null, "2024-06-01T00:00:00Z", false)]
    [InlineData("assertionMethod", "#k", "2024-06-01T00:00:00Z", "keyCompromise", "2024-05-01T00:00:00Z", false)]
    [InlineData("assertionMethod", "#k", null, "keyCompromise", "2024-05-01T00:00:00Z", false)]
    [InlineData("assertionMethod", "#k", "2024-06-01T00:00:00Z", null, "yesterday", false)]
    [InlineData("assertionMethod", "#k", null, null, "yesterday", true)]
    public void PurposeAndRevocation(string purpose, string listed, string? revoked, string? reason, string created, bool ok)
    {
        var vm = new VerificationMethodEntry { Id = "did:a:b#k", Revoked = revoked, RevocationReason = reason };
        var doc = new DidDocument { Id = "did:a:b", VerificationMethod = [vm], AssertionMethod = [listed], Authentication = [] };
        var error = Record.Exception(() => StrictPurposeCheck.Enforce(doc, vm, purpose, created));
        Assert.Equal(ok, error == null);
    }

    // DI-030: the check runs after a valid signature, in every suite.
    [Theory]
    [InlineData("rdfc")]
    [InlineData("secp")]
    [InlineData("jwsRS256")]
    [InlineData("sdDerived")]
    [InlineData("jwtProof65")]
    [InlineData("legacyP256")]
    public void RevokedKey_IsRejectedByEverySuite(string name)
    {
        var doc = DidDocument();
        foreach (var vm in doc.VerificationMethod) vm.RevocationReason = "keyCompromise";
        var e = Assert.Throws<InvalidOperationException>(() => Map(name).VerifyProof(new MemoryDidDocumentResolver(doc)));
        Assert.Contains("hard reason", e.Message);
    }

    // DI-067
    [Fact]
    public void SuiteFollowsTheKey()
    {
        Assert.Equal("DataIntegrityProof", JsonMap.SigningSuiteForKey(VerificationMethodKeyKind.P256));
        Assert.Equal("EcdsaSecp256k1Signature2019", JsonMap.SigningSuiteForKey(VerificationMethodKeyKind.Secp256k1));
        Assert.Throws<NotSupportedException>(() => JsonMap.SigningSuiteForKey(VerificationMethodKeyKind.Unknown));
    }

    // DI-068, 070, 071, 084
    [Fact]
    public void Secp256k1_WireFormatAndLowS()
    {
        var n = SecNamedCurves.GetByName("secp256k1").N;
        var map = Doc();
        map.AddEcdsaSecp256k1Proof(digest =>
        {
            var sig = EcdsaSigner.Sign(digest, SecpHex); // 65 bytes, low-S
            var s = n.Subtract(new BigInteger(1, sig, 32, 32)).ToByteArrayUnsigned();
            Array.Clear(sig, 32, 32);
            s.CopyTo(sig, 64 - s.Length);
            return sig;
        }, SecpVm, "assertionMethod", Pila.CredentialSdk.DidComm.Credential.Common.Crypto.EcdsaRawVerifier.PublicKeyFromHex(
            Convert.ToHexString(SecNamedCurves.GetByName("secp256k1").G.Multiply(new BigInteger(SecpHex, 16)).GetEncoded(false)), "secp256k1"));
        var proof = JsonSerializer.SerializeToElement(map["proof"]);
        Assert.False(proof.TryGetProperty("cryptosuite", out _));
        Assert.False(proof.TryGetProperty("proofValue", out _));
        var jws = proof.GetProperty("jws").GetString()!.Split("..");
        Assert.Equal("{\"alg\":\"ES256K\",\"b64\":false,\"crit\":[\"b64\"]}", Encoding.UTF8.GetString(Base64UrlDecode(jws[0])));
        Assert.True(new BigInteger(1, Base64UrlDecode(jws[1]), 32, 32).CompareTo(n.ShiftRight(1)) <= 0);
        Assert.Equal(new object[] { V2, SecpContext }, (List<object>)map["@context"]);
        Assert.True(Verifies(map));
    }

    // DI-072 to 080
    [Fact]
    public void Secp256k1_VerificationIsStrict()
    {
        var signed = Map("secp");
        var jws = JsonSerializer.SerializeToElement(signed["proof"]).GetProperty("jws").GetString()!;
        var parts = jws.Split("..");
        var signature = Base64UrlDecode(parts[1]);
        JsonMap With(string value) => Edit(signed, d => d["proof"]!["jws"] = value);
        string Header(string json) => Base64UrlEncode(Encoding.UTF8.GetBytes(json));

        var n = SecNamedCurves.GetByName("secp256k1").N;
        var highS = (byte[])signature.Clone();
        var s = n.Subtract(new BigInteger(1, signature, 32, 32)).ToByteArrayUnsigned();
        Array.Clear(highS, 32, 32);
        s.CopyTo(highS, 64 - s.Length);
        Rejects(With(parts[0] + ".." + Base64UrlEncode(highS)), "low-S");

        // 86 characters leave 4 unused bits: setting one keeps the bytes but not the spelling.
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        var last = alphabet[alphabet.IndexOf(parts[1][^1]) + 1];
        Rejects(With(parts[0] + ".." + parts[1][..^1] + last), "base64url");

        Rejects(With(parts[0] + ".." + Base64UrlEncode([.. signature, 0])), "65 bytes");
        Rejects(With(Header("""{"alg":"ES256K","b64":false,"crit":["b64"],"kid":"x"}""") + ".." + parts[1]), "verification failed");
        foreach (var header in new[]
        {
            """{"alg":"ES256","b64":false,"crit":["b64"]}""",
            """{"alg":"ES256K","crit":["b64"]}""",
            """{"alg":"ES256K","b64":true,"crit":["b64"]}""",
            """{"alg":"ES256K","b64":false,"crit":[]}""",
            """{"alg":"ES256K","b64":false,"crit":["b64",1]}""",
        })
        {
            Assert.False(Verifies(With(Header(header) + ".." + parts[1])));
        }
        Rejects(With(parts[0] + "." + parts[1]), "malformed detached JWS");
        Rejects(Edit(signed, d => d["proof"]!["verificationMethod"] = P256Vm), "secp256k1 key");

        // DI-075: extra header fields that were signed are accepted.
        var extra = Doc($"[\"{V2}\",\"{SecpContext}\"]");
        var proof = new Proof { Type = "EcdsaSecp256k1Signature2019", Created = "2024-01-01T00:00:00Z", VerificationMethod = SecpVm, ProofPurpose = "assertionMethod" };
        var header2 = Header("""{"alg":"ES256K","b64":false,"crit":["b64"],"kid":"k"}""");
        var input = JwsDetached.SigningInput(header2, extra.ProofHashData(extra.DocumentDigest(), proof));
        proof.Jws = header2 + ".." + Base64UrlEncode(EcdsaSigner.Sign(System.Security.Cryptography.SHA256.HashData(input), SecpHex)[..64]);
        extra.AddCustomProof(proof);
        Assert.True(Verifies(extra));
    }

    // DI-081, 082, 085 to 087
    [Fact]
    public void Secp256k1_SigningRefusals()
    {
        var map = Doc();
        var e = Assert.Throws<InvalidOperationException>(() => map.AddEcdsaSecp256k1Proof(SecpHex, SecpVm, "assertionMethod", P256Signer.PublicFromPrivate(P256Hex)));
        Assert.Contains("needs a secp256k1 key", e.Message);
        var secpPublic = EcdsaRawVerifier.PublicKeyFromHex(Convert.ToHexString(SecNamedCurves.GetByName("secp256k1").G.Multiply(BigInteger.Two).GetEncoded(false)), "secp256k1");
        e = Assert.Throws<InvalidOperationException>(() => map.AddEcdsaSecp256k1Proof(SecpHex, SecpVm, "assertionMethod", secpPublic));
        Assert.Contains("does not hold that key", e.Message);
        Assert.False(map.ContainsKey("proof"));
        Assert.Equal(Json(Doc()["@context"]), Json(map["@context"]));

        foreach (var context in new[] { "\"https://www.w3.org/2018/credentials/v1\"", "\"https://www.w3.org/2018/credentials/v1.jsonld\"", $"[\"{V2}\",\"{SecpContext}\"]" })
        {
            var v1 = Doc(context);
            var before = Json(v1["@context"]);
            v1.AddEcdsaSecp256k1Proof(SecpHex, SecpVm, "assertionMethod");
            Assert.Equal(before, Json(v1["@context"]));
        }
    }

    // DI-097 to 099
    [Fact]
    public void JsonWebSignature2020_Refusals()
    {
        var signed = Map("jwsRS256");
        Rejects(Edit(signed, d => d["proof"]!["verificationMethod"] = P256Vm), "expected JsonWebKey2020");
        var doc = DidDocument();
        doc.VerificationMethod.Single(v => v.Id == Issuer + "#rsa").PublicKeyJwk = null;
        Assert.Throws<InvalidOperationException>(() => signed.VerifyProof(new MemoryDidDocumentResolver(doc)));
        var signature = JsonSerializer.SerializeToElement(signed["proof"]).GetProperty("jws").GetString()!.Split("..")[1];
        foreach (var alg in new[] { "ES256K", "HS256", "none" })
        {
            var header = Base64UrlEncode(Encoding.UTF8.GetBytes($$"""{"alg":"{{alg}}","b64":false,"crit":["b64"]}"""));
            Rejects(Edit(signed, d => d["proof"]!["jws"] = header + ".." + signature), "unsupported JsonWebSignature2020 alg");
        }
        // Go's verifiers accept any salt length for PS*, but not a PKCS#1 signature under a PS header.
        var ps = Base64UrlEncode(Encoding.UTF8.GetBytes("""{"alg":"PS256","b64":false,"crit":["b64"]}"""));
        Assert.False(Verifies(Edit(signed, d => d["proof"]!["jws"] = ps + ".." + signature)));

        Assert.Throws<InvalidOperationException>(() => Doc().AddJwsProof(_ => new byte[65], P256Vm, "assertionMethod", "ES256"));
        Assert.Throws<InvalidOperationException>(() => Doc().AddJwsProof(_ => new byte[64], P256Vm, "assertionMethod"));
        Assert.Throws<NotSupportedException>(() => Doc().AddJwsProof(_ => new byte[64], P256Vm, "assertionMethod", "HS256"));
        // DI-226
        var key = new Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters(false,
            new BigInteger(1, Base64UrlDecode(Root.GetProperty("rsaN").GetString()!)), BigInteger.ValueOf(65537));
        Assert.Throws<NotSupportedException>(() => RsaJwsVerifier.Verify("ES256", key, [], []));
        Assert.Throws<ArgumentNullException>(() => RsaJwsVerifier.Verify("RS256", null!, [], []));
    }

    // DI-103, 105 (.NET binds the token to the document; Go does not)
    [Fact]
    public void JwtProof2020_IsBoundToItsDocument()
    {
        var signed = Map("jwtProof65");
        Assert.False(Verifies(Edit(signed, d => d["credentialSubject"]!["name"] = "Mallory")));
        Assert.False(Verifies(Edit(signed, d => d["extra"] = "claim")));
        Assert.False(Verifies(Edit(signed, d => d.Remove("id"))));
        Assert.False(Verifies(Edit(signed, d => d["proof"]!.AsObject().Remove("jwt"))));
        Assert.False(Verifies(Edit(signed, d => d["proof"]!["jwt"] = "a.b")));
        Assert.False(Verifies(Edit(signed, d => d["proof"]!["jwt"] = "a.b.!")));
        Assert.False(Verifies(Edit(signed, d => d["proof"] = new JsonArray(d["proof"]!.DeepClone()))));
        Assert.True(Verifies(Edit(signed, d => d["proof"]!["proofPurpose"] = "ignored")));
    }

    // The registered-claim form: members the vc object omits come from iss, sub, jti, nbf and exp.
    [Fact]
    public void JwtProof2020_AcceptsRegisteredClaims()
    {
        string Segment(string json) => Base64UrlEncode(Encoding.UTF8.GetBytes(json));
        var input = Segment("""{"alg":"ES256K"}""") + "." + Segment(
            """{"iss":"did:example:issuer","sub":"did:example:s","jti":"urn:a:1","nbf":1704067200,"exp":1735689600,"vc":{"type":["VerifiableCredential"],"credentialSubject":{"name":"A"}}}""");
        var signature = Convert.FromHexString(Secp256k1.SignMessage(Convert.FromHexString(SecpHex), Encoding.UTF8.GetBytes(input)));
        var map = Parse($$"""
        {"type":["VerifiableCredential"],"issuer":{"id":"did:example:issuer"},"id":"urn:a:1",
         "issuanceDate":"2024-01-01T00:00:00.000Z","expirationDate":"2025-01-01T00:00:00Z",
         "credentialSubject":{"id":"did:example:s","name":"A"},
         "proof":{"type":"JwtProof2020","verificationMethod":"{{SecpVm}}","jwt":"{{input}}.{{Base64UrlEncode(signature)}}"} }
        """);
        Assert.True(Verifies(map));
        Assert.False(Verifies(Edit(map, d => d["issuer"] = "did:example:other")));
        Assert.False(Verifies(Edit(map, d => d["issuer"]!["name"] = "unsigned")));
        Assert.False(Verifies(Edit(map, d => d["expirationDate"] = "2035-01-01T00:00:00Z")));
        Assert.False(Verifies(Edit(map, d => d["credentialSubject"]!["id"] = "did:example:t")));
    }

    // DI-115, 124 to 127, 131
    [Fact]
    public void EcdsaSd_Refusals()
    {
        var map = Map("rdfc");
        var before = Json(map);
        Assert.Throws<InvalidOperationException>(() => map.AddEcdsaSdBaseProof(P256Hex, P256Vm, "assertionMethod"));
        Assert.Equal(before, Json(map));
        Assert.Throws<InvalidOperationException>(() => map.DeriveEcdsaSd([]));
        Assert.Throws<InvalidOperationException>(() => Doc().DeriveEcdsaSd([]));
        var e = Assert.Throws<InvalidOperationException>(() => Map("sdDerived").DeriveEcdsaSd([]));
        Assert.Contains("wrong header", e.Message);
        var noMandatory = Doc();
        noMandatory.AddEcdsaSdBaseProof(P256Hex, P256Vm, "assertionMethod");
        e = Assert.Throws<InvalidOperationException>(() => noMandatory.DeriveEcdsaSd(null));
        Assert.Contains("no statements to reveal", e.Message);
        var wrongArity = "u" + Base64UrlEncode([0xd9, 0x5d, 0x00, 0x81, 0x00]);
        Assert.ThrowsAny<Exception>(() => Sd.DeriveProof(new JObject(), wrongArity, []));
        foreach (var bad in new[] { "zabc", "u!!", "u" + Base64UrlEncode([0xd9, 0x5d, 0x07]), "" })
        {
            Assert.False(Verifies(Edit(Map("sdBase"), d => d["proof"]!["proofValue"] = bad)));
        }
    }

    // DI-139 to 142, 146, 147, 151, 155, 158
    [Fact]
    public void JsonPointer_Selection()
    {
        var doc = JObject.Parse("""
        {"@context":"urn:c:c","id":"urn:root:1","type":["R"],"a":{"id":"_:blank","type":"A","b/c":1,"d~e":2,"f":3},
         "list":[{"x":1,"y":2},{"x":3,"y":4}]}
        """);
        string? Select(params string[] pointers) => Sd.SelectJsonLd(doc, pointers)?.ToString(Newtonsoft.Json.Formatting.None);
        const string root = "\"@context\":\"urn:c:c\",\"id\":\"urn:root:1\",\"type\":[\"R\"]";
        var before = doc.ToString();
        Assert.Equal("{" + root + ",\"a\":{\"type\":\"A\",\"b/c\":1,\"d~e\":2}}", Select("/a/b~1c", "/a/d~0e"));
        Assert.Equal("{" + root + ",\"list\":[{\"y\":2},{\"x\":3}]}", Select("/list/0/y", "/list/1/x", "/list/1/x"));
        var outer = "{" + root + ",\"a\":{\"id\":\"_:blank\",\"type\":\"A\",\"b/c\":1,\"d~e\":2,\"f\":3}}";
        Assert.Equal(outer, Select("/a", "/a/f"));
        Assert.Equal(outer, Select("/a/f", "/a"));
        Assert.True(JToken.DeepEquals(doc, Sd.SelectJsonLd(doc, [""])));
        Assert.Null(Select());
        Assert.Throws<InvalidOperationException>(() => Select("/a", "/a/missing"));
        Assert.Throws<InvalidOperationException>(() => Select("/list/2"));
        Assert.Equal(before, doc.ToString());
        foreach (var bad in new[] { "/list/", "/list/-1", "/list/1a", "/list/99999999999999999999" })
        {
            Assert.Throws<InvalidOperationException>(() => Sd.CheckPointers(doc, [bad]));
        }
        // An integer token is never an object key, however large.
        Assert.Throws<InvalidOperationException>(() => Sd.CheckPointers(JObject.Parse("{\"o\":{\"3000000000\":1}}"), ["/o/3000000000"]));
    }

    // DI-175, 177
    [Fact]
    public void Canonicalizers_HandleHostileShapes()
    {
        Assert.Throws<ArgumentNullException>(() => Canonicalizer.CanonicalizeDocument(null!));
        Assert.Throws<ArgumentNullException>(() => Canonicalizer.ComputeDigest(null!));
        var lines = Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.SdJsonLd.ToNQuads(
            JObject.Parse("""{"@id":"urn:a:b","urn:p:z":"1","urn:p:a":"2"}"""));
        Assert.Equal(new[] { "<urn:a:b> <urn:p:a> \"2\" .\n", "<urn:a:b> <urn:p:z> \"1\" .\n" }, lines);
    }

    // The signature bypass Go v1.14.1 has: claims added under a term mapped to something RDF conversion drops.
    [Theory]
    [InlineData("_:x", "rdfc")]
    [InlineData("_:x", "secp")]
    [InlineData("_:x", "sdBase")]
    [InlineData("_:x", "sdDerived")]
    public void AddedClaimsThatRdfWouldDrop_AreRejected(string iri, string name)
    {
        var added = Edit(Map(name), d =>
        {
            d["@context"]!.AsArray().Add(new JsonObject { ["role"] = iri });
            d["credentialSubject"]!["role"] = "admin";
        });
        Assert.False(Verifies(added));
    }

    // DI-223 to 225
    [Fact]
    public void RawVerifiers()
    {
        var pub = P256Signer.PublicFromPrivate(P256Hex);
        var digest = new byte[32];
        var sig = P256Signer.Sign(digest, P256Hex);
        var hex = Convert.ToHexString(sig);
        Assert.True(EcdsaRawVerifier.VerifyP256(pub, digest, sig));
        Assert.False(EcdsaRawVerifier.VerifyP256(pub, digest, [.. sig, 0]));
        Assert.True(EcdsaRawVerifier.Verify(pub, digest, [.. sig, 0]));
        Assert.True(EcdsaRawVerifier.VerifyHex(pub, hex + "00", digest));
        Assert.False(EcdsaRawVerifier.VerifyHex(pub, new string('1', 128), digest));
        Assert.Throws<InvalidOperationException>(() => EcdsaRawVerifier.VerifyHex(pub, "0102", digest));
        Assert.Throws<FormatException>(() => EcdsaRawVerifier.VerifyHex(pub, "zz", digest));
        Assert.Throws<ArgumentNullException>(() => EcdsaRawVerifier.VerifyHex(null!, hex, digest));

        var secp = SecNamedCurves.GetByName("secp256k1").G.Multiply(new BigInteger(SecpHex, 16));
        Assert.True(EcdsaKeyVerifier.VerifyKeyPairFromHex(SecpHex, Convert.ToHexString(secp.GetEncoded(true))));
        Assert.True(EcdsaKeyVerifier.VerifyKeyPairFromHex(SecpHex, Convert.ToHexString(secp.GetEncoded(false))));
        Assert.False(EcdsaKeyVerifier.VerifyKeyPairFromHex("01".PadLeft(64, '0'), Convert.ToHexString(secp.GetEncoded(false))));
    }
}
