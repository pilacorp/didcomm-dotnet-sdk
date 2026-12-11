using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Pila.CredentialSdk.DidComm.Credential.Common.Dto;
using Pila.CredentialSdk.DidComm.Credential.Common.JsonMap;
using Pila.CredentialSdk.DidComm.Credential.Common.Signers;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using Xunit;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;
using static Pila.CredentialSdk.DidComm.Tests.Credential.Vc.VcFixture;
using Go = Pila.CredentialSdk.DidComm.Tests.Credential.Vc.GoVcInterop;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Vc;

/// <summary>Module 1 cases VC-097 to VC-148: JSON-LD signing, external signing, verification and hashing.</summary>
public class VcJsonSigningTests
{
    private const string Di = "https://w3id.org/security/data-integrity/v2";
    private const string SecpContext = "https://w3id.org/security/suites/secp256k1-2019/v1";

    private static JsonCredential Signed(string issuer, ISignerProvider signer, params CredentialOpt[] opts)
    {
        var c = JsonCredential.NewJsonCredential(Contents(issuer));
        c.AddProofByProvider(signer, [VcFixture.WithResolver, .. opts]);
        return c;
    }

    private static JsonElement Doc(ICredential c) => JsonDocument.Parse(c.GetContents()).RootElement;

    private static JsonCredential Edit(JsonCredential c, Action<JsonObject> edit)
    {
        var node = JsonNode.Parse(c.GetContents())!.AsObject();
        edit(node);
        return JsonCredential.ParseJsonCredential(Encoding.UTF8.GetBytes(node.ToJsonString()));
    }

    private static void Verify(ICredential c, params CredentialOpt[] opts) => c.Verify([VcFixture.WithResolver, .. opts]);

    [Fact]
    public void SuiteFollowsTheKey() // VC-097, 098, 099, 100
    {
        foreach (var issuer in new[] { Go.P256Did, VcFixture.Multi })
        {
            var proof = Doc(Signed(issuer, P256)).GetProperty("proof");
            Assert.Equal("DataIntegrityProof", proof.GetProperty("type").GetString());
            Assert.Equal("ecdsa-rdfc-2019", proof.GetProperty("cryptosuite").GetString());
            Assert.Equal("assertionMethod", proof.GetProperty("proofPurpose").GetString());
            Verify(Signed(issuer, P256));
        }
        var k1 = Signed(Go.K1Did, K1);
        Assert.Equal("EcdsaSecp256k1Signature2019", Doc(k1).GetProperty("proof").GetProperty("type").GetString());
        Verify(k1);

        // One DID, two key types: the default is the latest key (key-2, P-256), a pin picks secp256k1.
        Assert.Equal("DataIntegrityProof", Doc(Signed(VcFixture.Issuer, P256)).GetProperty("proof").GetProperty("type").GetString());
        var pinned = Signed(VcFixture.Issuer, K1, CredentialOpts.WithVerificationMethodKey("key-1"));
        Assert.Equal("EcdsaSecp256k1Signature2019", Doc(pinned).GetProperty("proof").GetProperty("type").GetString());
        Verify(pinned);
        foreach (var pin in new[] { "#key-1", VcFixture.Issuer + "#key-1" })
        {
            Verify(Signed(VcFixture.Issuer, K1, CredentialOpts.WithVerificationMethodKey(pin)));
        }
    }

    [Fact]
    public void UnusableKeysAreRefused() // VC-101, 102, 103
    {
        Rejects(() => Signed(VcFixture.Rsa, P256), "unsupported key kind");
        Rejects(() => Signed(VcFixture.Odd, P256), "unrecognized key type");
        var c = ParseJson(new Dictionary<string, object?>(Document()) { ["issuer"] = new { name = "x" } });
        Rejects(() => c.AddProofByProvider(P256, VcFixture.WithResolver), "issuer is missing or invalid");
    }

    [Fact]
    public void AddProof_TakesARawP256Scalar_AddProofByKeyEitherCurve() // VC-104
    {
        var c = JsonCredential.NewJsonCredential(Contents());
        c.AddProof(Go.P256Hex, VcFixture.WithResolver);
        Assert.Equal("ecdsa-rdfc-2019", Doc(c).GetProperty("proof").GetProperty("cryptosuite").GetString());
        Verify(c);
        var k1 = JsonCredential.NewJsonCredential(Contents(Go.K1Did));
        k1.AddProofByKey(Go.K1Hex, VcFixture.WithResolver);
        Verify(k1);
    }

    [Theory] // VC-105, 106, 107
    [InlineData(Go.P256Did, true)]
    [InlineData(Go.K1Did, false)]
    public void ASignerThatDoesNotHoldTheKeyAttachesNothing(string issuer, bool wrongCurveIsP256)
    {
        var c = JsonCredential.NewJsonCredential(Contents(issuer));
        ISignerProvider[] wrong = wrongCurveIsP256
            ? [Wrong, P256Provider.FromFunc(Wrong.Sign)]
            : [P256, new DefaultProvider(VcFixture.OtherHex)];
        var before = Encoding.UTF8.GetString(c.GetContents());
        foreach (var signer in wrong)
        {
            Rejects(() => c.AddProofByProvider(signer, VcFixture.WithResolver), "does not verify against verification method");
        }
        // secp256k1 on a P-256 method returns 65 bytes, which ecdsa-rdfc-2019 refuses by length.
        if (wrongCurveIsP256) Rejects(() => c.AddProofByProvider(K1, VcFixture.WithResolver), "64-byte");
        Assert.Equal(before, Encoding.UTF8.GetString(c.GetContents())); // VC-112
    }

    [Fact]
    public void RevokedMethodsAreSkippedByDefault_AndRefusedWhenPinned() // VC-106, 107
    {
        var contents = Contents(VcFixture.Revoked);
        var json = Signed(VcFixture.Revoked, P256);
        Assert.Equal(VcFixture.Revoked + "#key-1", Doc(json).GetProperty("proof").GetProperty("verificationMethod").GetString());
        Verify(json);
        Verify(SignedJwt(contents));
        var sd = EcdsaSdCredential.NewEcdsaSdCredential(contents);
        sd.AddProofByProvider(P256, null, VcFixture.WithResolver);
        Verify(sd);
        var pin = CredentialOpts.WithVerificationMethodKey("key-2");
        Rejects(() => Signed(VcFixture.Revoked, P256, pin), "was revoked at");
        Rejects(() => JwtCredential.NewJwtCredential(contents, VcFixture.WithResolver, pin), "was revoked at");
    }

    [Fact]
    public void Secp256k1ProofShapeAndContext() // VC-108, 109, 110
    {
        var d = Doc(Signed(Go.K1Did, K1));
        var proof = d.GetProperty("proof");
        var jws = proof.GetProperty("jws").GetString()!;
        Assert.StartsWith("eyJhbGciOiJFUzI1NksiLCJiNjQiOmZhbHNlLCJjcml0IjpbImI2NCJdfQ..", jws);
        Assert.Equal(64, Pila.CredentialSdk.DidComm.Credential.Common.Util.Util.Base64UrlDecode(jws.Split("..")[1]).Length);
        Assert.False(proof.TryGetProperty("proofValue", out _) || proof.TryGetProperty("cryptosuite", out _));
        Assert.Equal([V2, Examples, SecpContext], d.GetProperty("@context").EnumerateArray().Select(e => e.GetString()));

        var document = Document(Go.K1Did);
        document["@context"] = new[] { V2, "https://w3id.org/security/v2" };
        var c = ParseJson(document);
        c.AddProofByProvider(K1, VcFixture.WithResolver);
        Assert.Equal(2, Doc(c).GetProperty("@context").GetArrayLength());
    }

    [Fact]
    public void AContextThatWouldChangeTheMeaningIsRefused() // VC-111, 112
    {
        var c = JsonCredential.ParseJsonCredential(Encoding.UTF8.GetBytes(
            $$"""
            {"@context":["{{V2}}",{"@vocab":"https://example.org/vocab#"}],"id":"urn:uuid:c","type":["VerifiableCredential"],
             "issuer":"{{Go.K1Did}}","credentialSubject":{"id":"did:example:subject","proof":"https://notary.example/1"} }
            """));
        var before = Encoding.UTF8.GetString(c.GetContents());
        Rejects(() => c.AddProofByProvider(K1, VcFixture.WithResolver), "changed what the document says");
        Assert.Equal(before, Encoding.UTF8.GetString(c.GetContents()));
    }

    [Fact]
    public void FailedSigningLeavesTheDocumentAsItWas() // VC-112, 113, 114
    {
        var failing = P256Provider.FromFunc(_ => throw new InvalidOperationException("hsm down"));
        var document = Document();
        document["@context"] = new[] { V1 };
        var before = Encoding.UTF8.GetString(ParseJson(document).GetContents());
        var rdfc = ParseJson(document);
        Rejects(() => rdfc.AddProofByProvider(failing, VcFixture.WithResolver), "hsm down");
        var sd = EcdsaSdCredential.ParseEcdsaSdCredential(JsonSerializer.SerializeToUtf8Bytes(document));
        Rejects(() => sd.AddProofByProvider(failing, null, VcFixture.WithResolver), "hsm down");
        var secpDocument = Document(Go.K1Did);
        var secp = ParseJson(secpDocument);
        var secpBefore = Encoding.UTF8.GetString(secp.GetContents());
        Rejects(() => secp.AddProofByProvider(P256, VcFixture.WithResolver), "signature");
        Assert.Equal(before, Encoding.UTF8.GetString(rdfc.GetContents()));
        Assert.Equal(before, Encoding.UTF8.GetString(sd.GetContents()));
        Assert.Equal(secpBefore, Encoding.UTF8.GetString(secp.GetContents()));

        var twice = Signed(Go.P256Did, P256);
        twice.AddProofByProvider(P256, VcFixture.WithResolver);
        Assert.Equal(2, Doc(twice).GetProperty("proof").GetArrayLength());
        Verify(twice);

        var again = EcdsaSdCredential.ParseEcdsaSdCredential(JsonSerializer.SerializeToUtf8Bytes(twice.Serialize()));
        Rejects(() => again.AddProofByProvider(P256, null, VcFixture.WithResolver), "already carries a proof");
    }

    // ---- external signing -------------------------------------------------

    private static (JsonCredential, Proof) External(ISignerProvider signer, string? overOtherDocument = null)
    {
        var c = JsonCredential.NewJsonCredential(Contents());
        var proof = new Proof
        {
            Type = "DataIntegrityProof", Cryptosuite = "ecdsa-rdfc-2019", Created = "2026-01-01T00:00:00Z",
            VerificationMethod = Go.P256Did + "#key-1", ProofPurpose = "assertionMethod",
        };
        var docHash = overOtherDocument == null
            ? c.GetSigningInput()
            : SHA256.HashData(Encoding.UTF8.GetBytes(overOtherDocument));
        var digest = c.CreateProofSigning(docHash, proof);
        Assert.Equal(32, digest.Length);
        proof.ProofValue = Multibase.EncodeBase58Btc(signer.Sign(digest));
        return (c, proof);
    }

    [Fact]
    public void ExternalSigning() // VC-115, 116, 117, 120, 121
    {
        var (c, proof) = External(P256);
        Assert.Equal(c.GetSigningInput(), JsonCredential.NewJsonCredential(Contents()).GetSigningInput());
        c.AddCustomProof(proof);
        Assert.True(((Dictionary<string, object>)c.Serialize()).ContainsKey("proof"));
        Verify(c);

        var (checkedCredential, good) = External(P256);
        checkedCredential.AddCustomProof(good, VcFixture.WithResolver, CredentialOpts.WithVerifyProof());
        Verify(checkedCredential);

        var (unchecked_, bad) = External(Wrong);
        unchecked_.AddCustomProof(bad);
        Rejects(() => Verify(unchecked_), "invalid proof");
    }

    [Fact]
    public void ExternalSigning_Refusals() // VC-118, 119, 122, 123, 124
    {
        var check = CredentialOpts.WithVerifyProof();
        var plain = JsonCredential.NewJsonCredential(Contents());
        Assert.Throws<ArgumentNullException>(() => plain.AddCustomProof(null!));
        var (c, proof) = External(P256);
        foreach (var value in new[] { "ab12", "", null })
        {
            proof.ProofValue = value;
            Rejects(() => c.AddCustomProof(proof), "base58btc");
        }
        foreach (var (credential, p) in new[] { External(Wrong), External(P256, "another document") })
        {
            Rejects(() => credential.AddCustomProof(p, VcFixture.WithResolver, check), "does not verify");
            Rejects(() => credential.Serialize(), "must have proof");
        }
        var other = new Proof { Type = "JsonWebSignature2020", Jws = "a..b", VerificationMethod = Go.P256Did + "#key-1" };
        Rejects(() => plain.AddCustomProof(other, VcFixture.WithResolver, check), "cannot be checked before it is attached");
        plain.AddCustomProof(other);
        plain.Serialize();
    }

    // ---- verification ------------------------------------------------------

    [Fact]
    public void Serialize_AndHash_NeedAProof() // VC-125
    {
        var c = JsonCredential.NewJsonCredential(Contents());
        Rejects(() => c.Serialize(), "must have proof");
        Rejects(() => c.Hash(), "must have proof");
    }

    [Fact]
    public void LegacyHexProof_WithASecp256k1Key_StillVerifies() // VC-126
    {
        const string did = "did:example:legacy-issuer";
        var c = JsonCredential.ParseJsonCredential("""
            {"@context":["https://www.w3.org/ns/credentials/v2","https://www.w3.org/ns/credentials/examples/v2"],
             "credentialSubject":{"age":30,"id":"did:example:legacy-subject","name":"Alice"},
             "id":"urn:uuid:7f1e2c3d-legacy-vc","issuer":"did:example:legacy-issuer",
             "proof":{"created":"2026-09-14T08:51:57Z","cryptosuite":"ecdsa-rdfc-2019","proofPurpose":"assertionMethod",
              "proofValue":"b95159fb2c2a5f9a5a04f23342eafb0aa66875a0c41b07c0d4f6bff3205a401f078c75299f88d6553cfdfce08050ca566736c23a47c6b575fef656e4f1ce768200",
              "type":"DataIntegrityProof","verificationMethod":"did:example:legacy-issuer#key-1"},
             "type":["VerifiableCredential","ExampleDegreeCredential"],"validFrom":"2025-01-01T00:00:00Z"}
            """u8.ToArray());
        c.Verify(CredentialOpts.WithResolver(new StaticDidResolver(VerificationMethodBuilder.NewDidDocument(did,
            VerificationMethodBuilder.NewSecp256k1Vm(did, "key-1",
                "04e962c45627a43f3bec0af18c6c780ddbacceb8275b5204d494bc2cc44dc96d9805e64ee5ffeb6d05ed37284636c7cf6bfbaaa0d131f950cecc43110ac5510cad")))));
    }

    // VC-127
    [Theory]
    [InlineData("RS256")]
    [InlineData("RS384")]
    [InlineData("RS512")]
    [InlineData("PS256")]
    [InlineData("PS384")]
    [InlineData("PS512")]
    public void JsonWebSignature2020_Verifies_AndRejectsTamperingAndOtherKeys(string alg)
    {
        using var rsa = RSA.Create(2048);
        const string did = "did:example:jws";
        var resolver = CredentialOpts.WithResolver(new StaticDidResolver(
            VerificationMethodBuilder.NewDidDocument(did, VerificationMethodBuilder.NewRsaVm(did, "key-1", rsa))));
        var c = ParseJson(Document(did));
        c.Data.AddJwsProof(new RsaProvider(rsa, alg).Sign, did + "#key-1", "assertionMethod", alg);
        c.Verify(resolver);
        Rejects(() => Edit(c, d => d["credentialSubject"]!["id"] = "did:example:mallory").Verify(resolver), "");
        using var other = RSA.Create(2048);
        Rejects(() => c.Verify(CredentialOpts.WithResolver(new StaticDidResolver(
            VerificationMethodBuilder.NewDidDocument(did, VerificationMethodBuilder.NewRsaVm(did, "key-1", other))))), "");
    }

    [Fact]
    public void ProofSets_MustAllVerify_AndOneBeByTheIssuer() // VC-130, 131, 132, 133
    {
        // Mixed suites: the context the secp256k1 suite needs is there before the first proof.
        var both = ParseJson(new Dictionary<string, object?>(Document(VcFixture.Issuer))
        {
            ["@context"] = new[] { V2, SecpContext },
        });
        both.AddProofByProvider(P256, VcFixture.WithResolver);
        both.AddProofByProvider(K1, VcFixture.WithResolver, CredentialOpts.WithVerificationMethodKey("key-1"));
        Verify(both);

        // Co-signer from another DID (Go TestMultiProof_CrossDIDVerificationMethods): each proof is resolved by its
        // own verificationMethod, and the issuer's is among them.
        var delegated = CredentialOpts.WithVerificationMethodKey(VcFixture.Other + "#key-1");
        var cross = Signed(Go.P256Did, P256);
        cross.AddProofByProvider(Wrong, VcFixture.WithResolver, delegated);
        Verify(cross);
        Verify(cross, CredentialOpts.WithProofVerificationMethod(Go.P256Did + "#key-1"));
        Rejects(() => Verify(cross, CredentialOpts.WithProofVerificationMethod(VcFixture.Other + "#key-1")),
            "does not match credential issuer");
        Rejects(() => Verify(cross, CredentialOpts.WithProofVerificationMethod("did:x:y#z")), "no proof found");

        // The binding still holds: without an issuer proof, any number of valid co-signers is refused.
        var others = ParseJson(Document(Go.P256Did));
        others.AddProofByProvider(Wrong, VcFixture.WithResolver, delegated);
        others.AddProofByProvider(Wrong, VcFixture.WithResolver, delegated);
        Rejects(() => Verify(others), "does not match credential issuer");
        // Nor does a forged "issuer proof" (the issuer's method, another key) beside a valid co-signer.
        others.Data.AddECDSAProof(Wrong.Sign, Go.P256Did + "#key-1", "assertionMethod");
        Rejects(() => Verify(others), "invalid proof");

        // One of N invalid rejects the set; selecting the good one passes.
        var partial = Signed(Go.P256Did, P256);
        partial.Data.AddECDSAProof(Wrong.Sign, Go.P256Did + "#key-1", "assertionMethod");
        Rejects(() => Verify(partial), "invalid proof");
        var onlyBad = Signed(VcFixture.Issuer, P256);
        onlyBad.Data.AddECDSAProof(Wrong.Sign, Go.P256Did + "#key-1", "assertionMethod");
        Rejects(() => Verify(onlyBad), "invalid proof");
        Verify(onlyBad, CredentialOpts.WithProofVerificationMethod(VcFixture.Issuer + "#key-2"));
    }

    [Fact]
    public void ACrossDidProofSetMadeByGoVerifies() // VC-131
    {
        var cross = GoGaps.Item("crossDid");
        using var rsa = RSA.Create();
        rsa.ImportParameters(new RSAParameters
        {
            Modulus = U.Base64UrlDecode(cross.GetProperty("n").GetString()!),
            Exponent = U.Base64UrlDecode(cross.GetProperty("e").GetString()!),
        });
        const string delegateDid = "did:example:delegate-rsa";
        var resolver = new StaticDidResolver(Go.Resolver.ResolveDocument(Go.P256Did),
            VerificationMethodBuilder.NewDidDocument(delegateDid, VerificationMethodBuilder.NewRsaVm(delegateDid, "key-1", rsa)));
        var c = JsonCredential.ParseJsonCredential(Encoding.UTF8.GetBytes(cross.GetProperty("document").GetString()!));
        c.Verify(CredentialOpts.WithResolver(resolver));
    }

    [Fact]
    public void ForgedOrDowngradedProofsAreRefused() // VC-128, 129, 134 to 140
    {
        var k1 = Signed(Go.K1Did, K1);
        var p256 = Signed(Go.P256Did, P256);
        void Refused(JsonCredential c, Action<JsonObject> edit, string message = "") =>
            Rejects(() => Verify(Edit(c, edit)), message);
        var jws = Doc(k1).GetProperty("proof").GetProperty("jws").GetString()!;
        var signature = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util.Base64UrlDecode(jws.Split("..")[1]);

        Refused(p256, d => d["credentialSubject"]!["name"] = "Mallory");
        Rejects(() => p256.Verify(CredentialOpts.WithResolver(new MemoryDidDocumentResolver(
            VerificationMethodBuilder.NewDidDocument(Go.P256Did, VerificationMethodBuilder.NewP256Vm(
                Go.P256Did, "key-1", P256Provider.FromHex(VcFixture.OtherHex).PublicKey!))))), "invalid proof");
        Refused(k1, d => d["proof"]!["verificationMethod"] = "04e962c45627a43f", "is not a DID URL");
        Refused(k1, d =>
        {
            var proof = d["proof"]!.AsObject();
            proof.Remove("jws");
            proof["type"] = "DataIntegrityProof";
            proof["cryptosuite"] = "ecdsa-rdfc-2019";
            proof["proofValue"] = new string('1', 128);
        });
        Refused(k1, d => d["proof"]!["created"] = "2020-01-01T00:00:00Z");
        Refused(k1, d => d["proof"]!["verificationMethod"] = VcFixture.Issuer + "#key-2", "does not hold a secp256k1 key");
        Refused(k1, d => d["proof"]!["proofValue"] = "zabc");
        var header = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util.Base64UrlEncode(
            "{\"alg\":\"ES256K\",\"b64\":false,\"crit\":[\"b64\"],\"kid\":\"x\"}"u8.ToArray());
        Refused(k1, d => d["proof"]!["jws"] = header + ".." + jws.Split("..")[1]);
        foreach (var extra in new byte[] { 0x00, 0x1b, 0xff })
        {
            Refused(k1, d => d["proof"]!["jws"] = jws.Split("..")[0] + ".." +
                Pila.CredentialSdk.DidComm.Credential.Common.Util.Util.Base64UrlEncode([.. signature, extra]), "64");
        }
    }

    // ---- hashing ----------------------------------------------------------

    [Fact]
    public void Hash_IsStable_CoversTheProof_AndIgnoresKeyOrder() // VC-141 to 145
    {
        foreach (var c in new[] { Signed(Go.P256Did, P256), Signed(Go.K1Did, K1) })
        {
            var hash = c.Hash();
            Assert.Matches("^[0-9a-f]{64}$", hash);
            Assert.Equal(hash, c.Hash());
            var round = JsonCredential.ParseJsonCredential(JsonSerializer.SerializeToUtf8Bytes(c.Serialize()));
            Assert.Equal(hash, round.Hash());
            var reordered = Edit(c, d =>
            {
                var id = d["id"]!.DeepClone();
                d.Remove("id");
                d["id"] = id;
            });
            Assert.Equal(hash, reordered.Hash());
            Assert.NotEqual(hash, Edit(c, d => d["proof"]!["created"] = "2020-01-01T00:00:00Z").Hash());
        }
        // The first proof picks the canonicalizer: multibase is the signing one, jws and hex the legacy one.
        var multibase = Signed(Go.P256Did, P256);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.SdJsonLd
                .Canonicalize((Newtonsoft.Json.Linq.JObject)Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.SdJsonLd
                    .ParseJson(Encoding.UTF8.GetString(multibase.GetContents()))))).ToLowerInvariant(), multibase.Hash());
        foreach (var legacy in new[] { Signed(Go.K1Did, K1), Edit(multibase, d => d["proof"]!["proofValue"] = "abcd") })
        {
            Assert.Equal(Convert.ToHexString(legacy.Data.CanonicalizeFull()).ToLowerInvariant(), legacy.Hash());
        }
    }

    [Fact]
    public void Hash_PinnedFixture() // VC-146
    {
        var c = JsonCredential.ParseJsonCredential("""
            {"@context":["https://www.w3.org/ns/credentials/v2"],"id":"urn:uuid:3978344f-8596-4c3a-a978-8fcaba3903c5",
             "type":["VerifiableCredential"],"issuer":"did:example:issuer","validFrom":"2026-01-01T00:00:00Z",
             "credentialSubject":{"id":"did:example:subject"},
             "proof":{"type":"DataIntegrityProof","cryptosuite":"ecdsa-rdfc-2019","created":"2026-01-01T00:00:00Z",
              "verificationMethod":"did:example:issuer#key-1","proofPurpose":"assertionMethod",
              "proofValue":"z5xcgdyb8ZFV7tN9A8MdkkAjbcZQkDWqgxuxzuq5WtxrGNaTsGdTKw27Uod1Zfaj3SijwkD4HhU1rGWbyGBomZXuR"}}
            """u8.ToArray());
        Assert.Equal("b9cc154f79789ba3ba4c06d98e9c8b28230cebfc4b082c4309b17d90a8afe5d6", c.Hash());
    }

    [Fact]
    public void TokenHash_IsOfTheExactString() // VC-147, 148
    {
        var sd = SignedJose(opts: CredentialOpts.WithSdSelectivePaths("credentialSubject.name"));
        foreach (ICredential c in new ICredential[] { SignedJwt(), SignedJose(), sd })
        {
            var token = (string)c.Serialize();
            Assert.Equal(Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(token))).ToLowerInvariant(), c.Hash());
            Assert.Equal(c.Hash(), Pila.CredentialSdk.DidComm.Credential.Vc.Credential
                .ParseCredential(Encoding.ASCII.GetBytes(token)).Hash());
        }
        Rejects(() => JwtCredential.NewJwtCredential(Contents(), VcFixture.WithResolver).Hash(), "must be signed");
        Rejects(() => JoseCredential.NewJoseCredential(Contents(), VcFixture.WithResolver).Hash(), "must be signed");
    }
}
