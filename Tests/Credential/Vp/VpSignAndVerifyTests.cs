using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Pila.CredentialSdk.DidComm.Credential.Common.Dto;
using Pila.CredentialSdk.DidComm.Credential.Common.Signers;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using Pila.CredentialSdk.DidComm.Credential.Vp;
using Xunit;
using static Pila.CredentialSdk.DidComm.Tests.Credential.Vc.VcFixture;
using static Pila.CredentialSdk.DidComm.Tests.Credential.Vp.VpFixture;
using Fixture = Pila.CredentialSdk.DidComm.Tests.Credential.Vc.VcFixture;
using Go = Pila.CredentialSdk.DidComm.Tests.Credential.Vc.GoVcInterop;
using Vps = Pila.CredentialSdk.DidComm.Tests.Credential.Vp.VpFixture;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Vp;

/// <summary>Module 2 cases VP-065 to VP-157: signing, verification, challenge/domain, time, embedded credentials.</summary>
public class VpSignAndVerifyTests
{
    private static TokenPresentation[] Unsigned(string holder = Go.P256Did, params PresentationOpt[] opts) =>
    [
        JwtPresentation.NewJwtPresentation(Vps.Contents(holder), [Vps.Resolver, .. opts]),
        JosePresentation.NewJosePresentation(Vps.Contents(holder), [Vps.Resolver, .. opts]),
    ];

    private static byte[] Digest(TokenPresentation vp) => SHA256.HashData(vp.GetSigningInput());

    private static byte[] Wire(IPresentation vp) => Vps.Wire(vp);

    private static void Verify(IPresentation vp, params PresentationOpt[] opts) => vp.Verify([Vps.Resolver, .. opts]);

    private sealed class Spy : ISignerProvider
    {
        public int Calls;
        public byte[]? Last;
        public byte[] Sign(byte[] digest) { Calls++; Last = digest; return P256.Sign(digest); }
    }

    private static ISignerProvider Failing => P256Provider.FromFunc(_ => throw new InvalidOperationException("hsm down"));

    // ---- JWT and vp+jwt signing ----------------------------------------------

    [Fact]
    public void TokenSigning_DigestAndShapes() // VP-065, 066, 067, 068, 069, 070
    {
        foreach (var vp in Unsigned())
        {
            var spy = new Spy();
            vp.AddProofByProvider(spy);
            Assert.Equal(Digest(vp), spy.Last);
            var signature = ((string)vp.Serialize()).Split('.')[2];
            Assert.Equal(64, Pila.CredentialSdk.DidComm.Credential.Common.Util.Util.Base64UrlDecode(signature).Length);
        }
        foreach (var vp in Unsigned(Go.K1Did))
        {
            var raw = K1.Sign(Digest(vp));
            Assert.Equal(65, raw.Length);
            vp.AddCustomProof(new Proof { Signature = raw });
            Verify(vp);
            var token = vp.Serialize();
            var replace = PresentationOpts.WithReplaceProof();
            Rejects(() => vp.AddProofByProvider(P256, replace), "does not verify against verification method");
            Rejects(() => vp.AddCustomProof(new Proof { Signature = P256.Sign(Digest(vp)) }, replace), "does not verify");
            Rejects(() => vp.AddProofByProvider(P256Provider.FromFunc(_ => new byte[72]), replace), "64-byte r||s");
            Assert.Equal(token, vp.Serialize());
        }
        foreach (var vp in Unsigned())
        {
            Rejects(() => vp.AddProofByProvider(K1), "does not verify against verification method");
            Rejects(() => vp.AddProofByProvider(Wrong), "does not verify against verification method");
            Rejects(() => vp.AddCustomProof(new Proof { Signature = new byte[63] }), "64-byte r||s");
            Assert.Throws<ArgumentNullException>(() => vp.AddProofByProvider(null!));
            Assert.Throws<ArgumentNullException>(() => vp.AddCustomProof(null!));
            Rejects(() => vp.AddCustomProof(new Proof { Signature = [] }), "cannot be empty");
            Assert.Equal(2, ((string)vp.Serialize()).Split('.').Length);
        }
        Assert.Throws<ArgumentNullException>(() => JsonPresentation.NewJsonPresentation(Vps.Contents()).AddProofByProvider(null!));
    }

    [Fact]
    public void ExternalSigningOfTokens() // VP-071, 072
    {
        foreach (var vp in Unsigned())
        {
            vp.AddCustomProof(new Proof { Signature = P256.Sign(Digest(vp)) });
            Verify(vp);
        }
        var provided = Vps.SignedJwt(Vps.Contents(Go.K1Did), K1);
        var external = JwtPresentation.NewJwtPresentation(Vps.Contents(Go.K1Did), Vps.Resolver);
        external.AddCustomProof(new Proof { Signature = K1.Sign(Digest(external)) });
        Assert.Equal(provided.Serialize(), external.Serialize());
        var hex = JwtPresentation.NewJwtPresentation(Vps.Contents(Go.K1Did), Vps.Resolver);
        hex.AddProof(Go.K1Hex);
        Assert.Equal(provided.Serialize(), hex.Serialize());
    }

    [Fact]
    public void SigningRefusesBuildTimeOptions() // VP-073, 074
    {
        var pin = PresentationOpts.WithVerificationMethodKey("key-1");
        foreach (var vp in Unsigned())
        {
            var spy = new Spy();
            var input = vp.GetSigningInput();
            Rejects(() => vp.AddProofByProvider(spy, pin, PresentationOpts.WithChallenge("c")), "cannot be applied when signing a JWT");
            Assert.Equal(0, spy.Calls);
            Assert.Equal(input, vp.GetSigningInput());
            var proof = new Proof { Signature = P256.Sign(Digest(vp)) };
            Rejects(() => vp.AddCustomProof(proof, PresentationOpts.WithChallenge("c")), "cannot be applied by AddCustomProof");
            Rejects(() => vp.AddCustomProof(proof, PresentationOpts.WithDomain("d")), "cannot be applied by AddCustomProof");
            Rejects(() => vp.AddCustomProof(proof, pin), "cannot be applied when signing a JWT");
        }
    }

    [Fact]
    public void ReSigning() // VP-075, 076, 077, 078
    {
        foreach (var vp in Unsigned(Go.P256Did, PresentationOpts.WithChallenge("one")))
        {
            vp.AddProofByProvider(P256);
            var token = vp.Serialize();
            Rejects(() => vp.AddProofByProvider(P256), "already signed");
            Assert.Equal(token, vp.Serialize());

            Rejects(() => vp.AddProofByProvider(Failing, PresentationOpts.WithReplaceProof(), PresentationOpts.WithChallenge("two")),
                "hsm down");
            Assert.Equal(token, vp.Serialize());
            Verify(vp, PresentationOpts.WithExpectedChallenge("one"));

            vp.AddProofByProvider(P256, PresentationOpts.WithReplaceProof(), PresentationOpts.WithChallenge("two"));
            Assert.NotEqual(token, vp.Serialize());
            Verify(vp, PresentationOpts.WithExpectedChallenge("two"));
            Rejects(() => Verify(vp, PresentationOpts.WithExpectedChallenge("one")), "does not match expected challenge");
        }
        foreach (var vp in Unsigned())
        {
            Rejects(() => vp.AddProofByProvider(Failing, PresentationOpts.WithChallenge("left"), PresentationOpts.WithDomain("over")),
                "hsm down");
            vp.AddProofByProvider(P256);
            Assert.Null(vp.ExtractField("nonce"));
            Rejects(() => Verify(vp, PresentationOpts.WithExpectedDomain("over")), "does not match expected domain");
        }
    }

    [Fact]
    public void SigningIgnoresVerifyOnlyOptions_AndRunsContentChecksFirst() // VP-079, 080
    {
        PresentationOpt[] verifyOnly =
        [
            PresentationOpts.WithVerifyProof(), PresentationOpts.WithExpectedChallenge("x"),
            PresentationOpts.WithExpectedDomain("y"), PresentationOpts.WithRequireAudience(),
        ];
        foreach (var vp in Unsigned()) vp.AddProofByProvider(P256, verifyOnly);
        JsonPresentation.NewJsonPresentation(Vps.Contents()).AddProofByProvider(P256, [Vps.Resolver, .. verifyOnly]);

        var future = Vps.Contents();
        future.ValidFrom = DateTime.UtcNow.AddHours(1);
        var check = PresentationOpts.WithCheckExpiration();
        var spy = new Spy();
        var json = JsonPresentation.NewJsonPresentation(future);
        Rejects(() => json.AddProofByProvider(spy, Vps.Resolver, check), "not valid yet");
        Rejects(() => JwtPresentation.NewJwtPresentation(future, Vps.Resolver).AddProofByProvider(spy, check), "not valid yet");
        Rejects(() => JosePresentation.NewJosePresentation(future, Vps.Resolver).AddProofByProvider(spy, check), "not valid yet");
        Assert.Equal(0, spy.Calls);
        Rejects(() => json.Serialize(), "must have proof");
    }

    // ---- JSON-LD signing -----------------------------------------------------

    private static JsonElement Doc(IPresentation vp) => JsonDocument.Parse(vp.GetContents()).RootElement;

    private static JsonElement ProofOf(IPresentation vp) => Doc(vp).GetProperty("proof");

    [Fact]
    public void JsonSuites() // VP-081, 082, 083, 084
    {
        foreach (var holder in new[] { Go.P256Did, Fixture.Multi })
        {
            var proof = ProofOf(Vps.SignedJson(Vps.Contents(holder)));
            Assert.Equal("DataIntegrityProof", proof.GetProperty("type").GetString());
            Assert.Equal("ecdsa-rdfc-2019", proof.GetProperty("cryptosuite").GetString());
            Assert.Equal("authentication", proof.GetProperty("proofPurpose").GetString());
            Verify(Vps.SignedJson(Vps.Contents(holder)));
        }
        var k1 = Vps.SignedJson(Vps.Contents(Go.K1Did), K1);
        Assert.Equal("EcdsaSecp256k1Signature2019", ProofOf(k1).GetProperty("type").GetString());
        Assert.Contains("..", ProofOf(k1).GetProperty("jws").GetString());
        Assert.Equal([V2, "https://w3id.org/security/suites/secp256k1-2019/v1"],
            Doc(k1).GetProperty("@context").EnumerateArray().Select(e => e.GetString()));
        Verify(k1);
        Rejects(() => Vps.SignedJson(Vps.Contents(Fixture.Rsa)), "unsupported key kind");

        var hex = JsonPresentation.NewJsonPresentation(Vps.Contents());
        hex.AddProof(Go.P256Hex, Vps.Resolver);
        Verify(hex);
    }

    private static JsonPresentation Parsed(object document, params PresentationOpt[] opts) =>
        JsonPresentation.ParseJsonPresentation(JsonSerializer.SerializeToUtf8Bytes(document), opts);

    [Fact]
    public void HolderShapes() // VP-085, 086, 152
    {
        var payload = Vps.Payload();
        payload["holder"] = new Dictionary<string, object> { ["id"] = Go.P256Did, ["type"] = "VerifiablePresentation" };
        var vp = Parsed(payload);
        vp.AddProofByProvider(P256, Vps.Resolver);
        Verify(vp);
        Assert.Equal(Go.P256Did, vp.ExtractField("holder.id"));
        foreach (var holder in new object?[] { new { type = "x" }, "", null })
        {
            var bad = Vps.Payload();
            bad["holder"] = holder;
            Rejects(() => Parsed(bad).AddProofByProvider(P256, Vps.Resolver), "holder is missing or invalid");
        }
    }

    [Fact]
    public void RevokedKeys() // VP-087, 088
    {
        var vp = Vps.SignedJson(Vps.Contents(Fixture.Revoked));
        Assert.Equal(Fixture.Revoked + "#key-1", ProofOf(vp).GetProperty("verificationMethod").GetString());
        Verify(vp);
        Rejects(() => Vps.SignedJson(Vps.Contents(Fixture.Revoked), P256, PresentationOpts.WithVerificationMethodKey("key-2")),
            "was revoked at");
    }

    [Fact]
    public void ChallengeAndDomainAreSigned_AndEmbeddedCredentialsKept() // VP-089, 090, 123
    {
        foreach (var (holder, signer) in new[] { (Go.P256Did, P256), (Go.K1Did, K1) })
        {
            var credential = Fixture.SignedJson();
            var vp = Vps.SignedJson(Vps.Contents(holder, credential), signer,
                PresentationOpts.WithChallenge("c"), PresentationOpts.WithDomain("d"));
            Assert.Equal("c", ProofOf(vp).GetProperty("challenge").GetString());
            Assert.Equal("d", ProofOf(vp).GetProperty("domain").GetString());
            var round = JsonPresentation.ParseJsonPresentation(Wire(vp));
            Verify(round, PresentationOpts.WithVCValidation(), PresentationOpts.WithExpectedChallenge("c"),
                PresentationOpts.WithExpectedDomain("d"));
            Assert.Equal(Encoding.UTF8.GetString(credential.GetContents()),
                Doc(round).GetProperty("verifiableCredential")[0].GetRawText());

            var tampered = JsonNode.Parse(vp.GetContents())!;
            tampered["proof"]!["challenge"] = "other";
            Rejects(() => Verify(Parsed(tampered)), "");
        }
    }

    [Fact]
    public void UndefinedTermsFailSigning() // VP-091, 092
    {
        var payload = Vps.Payload();
        payload["validUntil"] = "2099-01-01T00:00:00Z";
        Rejects(() => Parsed(payload).AddProofByProvider(K1, Vps.Resolver), "");
        payload["holder"] = Go.K1Did;
        payload["@context"] = new object[]
        {
            V2, new Dictionary<string, object> { ["validUntil"] = "https://www.w3.org/2018/credentials#validUntil" },
        };
        var vp = Parsed(payload);
        vp.AddProofByProvider(K1, Vps.Resolver);
        Verify(vp);
        Assert.Equal("2099-01-01T00:00:00Z", vp.ExtractField("validUntil"));
    }

    [Fact]
    public void ProofSet_AndReplaceProof() // VP-093, 094, 114, 115, 126
    {
        var replace = PresentationOpts.WithReplaceProof();
        var empty = JsonPresentation.NewJsonPresentation(Vps.Contents(Fixture.Issuer));
        Rejects(() => empty.AddProofByProvider(P256, Vps.Resolver, replace), "does not apply to JSON-LD");
        Rejects(() => empty.AddCustomProof(new Proof { Type = "X" }, replace), "does not apply to JSON-LD");
        Rejects(() => empty.Serialize(), "must have proof");

        var vp = Vps.SignedJson(Vps.Contents(Fixture.Issuer), P256, PresentationOpts.WithChallenge("c"));
        vp.AddProofByProvider(P256, Vps.Resolver);
        Assert.Equal(2, ProofOf(vp).GetArrayLength());
        Verify(vp);
        // Every checked proof must carry the expected value; the second has no challenge.
        Rejects(() => Verify(vp, PresentationOpts.WithExpectedChallenge("c")), "challenge");

        vp.Data.AddECDSAProof(Wrong.Sign, Go.P256Did + "#key-1", "authentication");
        Rejects(() => Verify(vp), "invalid proof");
        Verify(vp, PresentationOpts.WithProofVerificationMethod(Fixture.Issuer + "#key-2"));
        Rejects(() => Verify(vp, PresentationOpts.WithProofVerificationMethod("did:a:b#c")), "no proof found");
    }

    [Fact]
    public void AProofByAnotherDidThanTheHolderIsRefused()
    {
        var vp = Vps.SignedJson(Vps.Contents(), Wrong, PresentationOpts.WithVerificationMethodKey(Fixture.Other + "#key-1"));
        Rejects(() => Verify(vp), "does not match presentation holder");
    }

    [Fact]
    public void ACoSignerNeitherReplacesTheHolderNorSatisfiesChallengeOrDomain()
    {
        var coSigner = PresentationOpts.WithVerificationMethodKey(Fixture.Other + "#key-1");
        var expected = new[] { PresentationOpts.WithExpectedChallenge("new"), PresentationOpts.WithExpectedDomain("d") };
        PresentationOpt[] Bound(string challenge) =>
            [PresentationOpts.WithChallenge(challenge), PresentationOpts.WithDomain("d")];
        JsonPresentation Both(PresentationOpt[] holder, PresentationOpt[] other)
        {
            var vp = Vps.SignedJson(Vps.Contents(), P256, holder);
            vp.AddProofByProvider(Wrong, [Vps.Resolver, coSigner, .. other]);
            return vp;
        }

        Verify(Both(Bound("new"), Bound("new")), expected);

        // Replay: a captured presentation (challenge "old", or none) with a third party's proof for "new" appended.
        foreach (var holder in new[] { Bound("old"), Array.Empty<PresentationOpt>() })
        {
            var replay = Both(holder, Bound("new"));
            Verify(replay);
            Rejects(() => Verify(replay, expected), "does not match expected");
            Rejects(() => Verify(replay, [.. expected,
                PresentationOpts.WithProofVerificationMethod(Fixture.Other + "#key-1")]),
                "does not match presentation holder");
        }
        // As Go, a co-signer without the expected values fails the set unless the holder proof is selected.
        var unbound = Both(Bound("new"), []);
        Rejects(() => Verify(unbound, expected), "does not match expected");
        Verify(unbound, [.. expected, PresentationOpts.WithProofVerificationMethod(Go.P256Did + "#key-1")]);
        // As Go, every proof naming the selected method must carry them, not only the first.
        unbound.AddProofByProvider(P256, Vps.Resolver);
        Rejects(() => Verify(unbound, [.. expected,
            PresentationOpts.WithProofVerificationMethod(Go.P256Did + "#key-1")]), "does not match expected");
    }

    // ---- external JSON-LD ------------------------------------------------------

    private static (JsonPresentation, Proof) External(Action<Proof>? afterSigning = null, ISignerProvider? signer = null)
    {
        var vp = JsonPresentation.NewJsonPresentation(Vps.Contents());
        var proof = new Proof
        {
            Type = "DataIntegrityProof", Cryptosuite = "ecdsa-rdfc-2019", Created = "2026-01-01T00:00:00Z",
            VerificationMethod = Go.P256Did + "#key-1", ProofPurpose = "authentication", Challenge = "c", Domain = "d",
        };
        proof.ProofValue = Multibase.EncodeBase58Btc((signer ?? P256).Sign(vp.CreateProofSigning(vp.GetSigningInput(), proof)));
        afterSigning?.Invoke(proof);
        return (vp, proof);
    }

    [Fact]
    public void ExternalJsonSigning() // VP-095, 099, 100
    {
        var (vp, proof) = External();
        vp.AddCustomProof(proof);
        Assert.Equal("c", ProofOf(vp).GetProperty("challenge").GetString());
        Assert.Equal("d", ProofOf(vp).GetProperty("domain").GetString());
        Assert.StartsWith("z", ProofOf(vp).GetProperty("proofValue").GetString());
        Verify(vp, PresentationOpts.WithExpectedChallenge("c"), PresentationOpts.WithExpectedDomain("d"));

        var (checkedVp, good) = External();
        checkedVp.AddCustomProof(good, Vps.Resolver, PresentationOpts.WithVerifyProof());
        Verify(checkedVp);

        var (unchecked_, bad) = External(signer: Wrong);
        unchecked_.AddCustomProof(bad);
        Rejects(() => Verify(unchecked_), "invalid proof");
    }

    [Fact]
    public void ExternalJsonSigning_Refusals() // VP-096, 097, 098, 101, 102
    {
        var (vp, proof) = External();
        Assert.Throws<ArgumentNullException>(() => vp.AddCustomProof(null!));
        foreach (var option in new[]
                 {
                     PresentationOpts.WithChallenge("c"), PresentationOpts.WithDomain("d"),
                     PresentationOpts.WithVerificationMethodKey("key-1"),
                 })
        {
            Rejects(() => vp.AddCustomProof(proof, option), "on the proof you sign");
        }
        foreach (var value in new[] { "00ff", "" })
        {
            proof.ProofValue = value;
            Rejects(() => vp.AddCustomProof(proof), "base58btc");
        }
        foreach (var (target, changed) in new[] { External(p => p.Challenge = "z"), External(p => p.Domain = "z") })
        {
            Rejects(() => target.AddCustomProof(changed, Vps.Resolver, PresentationOpts.WithVerifyProof()), "does not verify");
            Rejects(() => target.Serialize(), "must have proof");
        }
        Rejects(() => vp.Serialize(), "must have proof");
    }

    // ---- verification --------------------------------------------------------

    [Fact]
    public void Verify_AlwaysChecksTheProof_AndNamesAnUnsignedToken() // VP-103, 104, 122
    {
        foreach (var vp in Unsigned()) Rejects(() => Verify(vp), "presentation is not signed");
        Rejects(() => Verify(JsonPresentation.NewJsonPresentation(Vps.Contents())), "no proof");
        Rejects(() => Parsed(Vps.Payload(), Vps.Resolver, PresentationOpts.WithExpectedChallenge("c")), "no proof");
    }

    [Fact]
    public void HolderForgeryThroughTheSignerBinding() // VP-105, 106, 107, 108
    {
        var key = VerificationMethodBuilder.NewP256Vm(Go.P256Did, "key-1", P256Provider.FromHex(Go.P256Hex).PublicKey!);
        var assertionOnly = PresentationOpts.WithResolver(new MemoryDidDocumentResolver(new DidDocument
        {
            Id = Go.P256Did, VerificationMethod = [key], AssertionMethod = [key.Id],
        }));
        var honest = Token("vp+jwt", Vps.Payload());
        Rejects(() => JosePresentation.ParseJosePresentation(honest).Verify(assertionOnly), "purpose 'authentication'");
        Verify(JosePresentation.ParseJosePresentation(honest));

        var issuerOnly = Vps.Payload();
        issuerOnly.Remove("holder");
        issuerOnly["issuer"] = Go.P256Did;
        Rejects(() => Verify(JosePresentation.ParseJosePresentation(Token("vp+jwt", issuerOnly))), "signer");

        var attacker = Token("vp+jwt", Vps.Payload(), Fixture.Other + "#key-1", Wrong);
        Rejects(() => Verify(JosePresentation.ParseJosePresentation(attacker)), "not found");
    }

    [Fact]
    public void TamperedAudienceFailsTheSignature() // VP-109
    {
        var token = (string)Vps.SignedJwt(null, null, PresentationOpts.WithDomain("a")).Serialize();
        var parts = token.Split('.');
        var claims = JsonNode.Parse(Pila.CredentialSdk.DidComm.Credential.Common.Util.Util.Base64UrlDecode(parts[1]))!;
        claims["aud"] = "b";
        var forged = parts[0] + "." + Pila.CredentialSdk.DidComm.Credential.Common.Util.Util.Base64UrlEncode(
            Encoding.UTF8.GetBytes(claims.ToJsonString())) + "." + parts[2];
        Rejects(() => Verify(JwtPresentation.ParseJwtPresentation(forged)), "signature");
    }

    private static long Unix(int seconds) => DateTimeOffset.UtcNow.ToUnixTimeSeconds() + seconds;

    [Theory] // VP-110
    [InlineData("exp", -60, "expired")]
    [InlineData("nbf", 600, "not valid before")]
    public void VpJwtTimeClaimsAreCheckedOnEveryVerification(string claim, int offset, string error)
    {
        var payload = Vps.Payload();
        payload[claim] = Unix(offset);
        var vp = JosePresentation.ParseJosePresentation(Token("vp+jwt", payload));
        Rejects(() => Verify(vp), error);
    }

    [Fact]
    public void OlderAndForeignJsonProofs() // VP-111, 112, 113
    {
        using var rsa = RSA.Create(2048);
        const string did = "did:example:jws-holder";
        var resolver = PresentationOpts.WithResolver(new StaticDidResolver(
            VerificationMethodBuilder.NewDidDocument(did, VerificationMethodBuilder.NewRsaVm(did, "key-1", rsa))));
        var payload = Vps.Payload();
        payload["holder"] = did;
        var vp = Parsed(payload);
        vp.Data.AddJwsProof(new RsaProvider(rsa, "RS256").Sign, did + "#key-1", "authentication");
        vp.Verify(resolver);

        // A legacy hex proof: secp256k1 over the document alone.
        var legacy = Vps.Payload();
        legacy["holder"] = Go.K1Did;
        var digest = Parsed(legacy).Data.LegacyHexCanonicalize();
        legacy["proof"] = new
        {
            type = "DataIntegrityProof", cryptosuite = "ecdsa-rdfc-2019", created = "2026-01-01T00:00:00Z",
            verificationMethod = Go.K1Did + "#key-1", proofPurpose = "authentication",
            proofValue = Convert.ToHexString(K1.Sign(digest)).ToLowerInvariant(),
        };
        Verify(Parsed(legacy));

        var own = JsonNode.Parse(Parsed(legacy).GetContents())!;
        own["proof"]!["verificationMethod"] = "04abcdef";
        Rejects(() => Verify(Parsed(own)), "is not a DID URL");
    }

    // ---- challenge, domain, audience --------------------------------------------

    private static IPresentation[] Bound(string? challenge, string? domain)
    {
        PresentationOpt[] opts = [PresentationOpts.WithChallenge(challenge!), PresentationOpts.WithDomain(domain!)];
        return [Vps.SignedJson(null, null, opts), Vps.SignedJwt(null, null, opts), Vps.SignedJose(null, null, opts)];
    }

    private static PresentationOpt Challenge(string c) => PresentationOpts.WithExpectedChallenge(c);
    private static PresentationOpt Domain(string d) => PresentationOpts.WithExpectedDomain(d);

    [Fact]
    public void ChallengeAndDomain() // VP-116 to 120, 127 to 130
    {
        var require = PresentationOpts.WithRequireAudience();
        foreach (var vp in Bound("c", "d"))
        {
            Verify(vp, Challenge("c"), Domain("d"));
            Verify(vp);
            Rejects(() => Verify(vp, Challenge("x")), "challenge");
            Rejects(() => Verify(vp, Domain("x")), "does not match expected");
            Rejects(() => Verify(vp, require), Presentation.ErrAudienceUnbound);
            Verify(vp, require, Domain("d"));
            Rejects(() => Verify(vp, require, Domain("x")), "does not match expected");
        }
        foreach (var vp in Bound(null, null))
        {
            Rejects(() => Verify(vp, Challenge("c")), "challenge");
            Rejects(() => Verify(vp, Domain("d")), "does not match expected");
            Rejects(() => Verify(vp, require), Presentation.ErrAudienceUnbound);
            Rejects(() => Verify(vp, require, Domain("d")), "does not match expected");
            Verify(vp, Challenge(""), Domain("")); // an empty expectation checks nothing
        }
    }

    [Fact]
    public void ExpectedValuesAtParseImplyVerification() // VP-121
    {
        var wire = Wire(Vps.SignedJson(null, null, PresentationOpts.WithChallenge("c")));
        Presentation.ParsePresentation(wire, Vps.Resolver, Challenge("c"));
        Rejects(() => Presentation.ParsePresentation(wire, Vps.Resolver, Challenge("x")), "challenge");
    }

    [Fact]
    public void DomainSets() // VP-124, 125
    {
        var vp = JsonPresentation.NewJsonPresentation(Vps.Contents());
        var proof = new Proof
        {
            Type = "DataIntegrityProof", Cryptosuite = "ecdsa-rdfc-2019", Created = "2026-01-01T00:00:00Z",
            VerificationMethod = Go.P256Did + "#key-1", ProofPurpose = "authentication",
            Extra = new() { ["domain"] = new List<object> { "a", "b" } },
        };
        proof.ProofValue = Multibase.EncodeBase58Btc(P256.Sign(vp.CreateProofSigning(vp.GetSigningInput(), proof)));
        vp.AddCustomProof(proof);
        Verify(vp, Domain("a"));
        Verify(vp, Domain("b"));
        Rejects(() => Verify(vp, Domain("c")), "does not match expected");

        foreach (var (aud, matches) in new (object, bool)[]
                 {
                     (new object[] { 5, "d" }, true), (new[] { "x" }, false), (5, false),
                     (new { d = "d" }, false), (new object[] { new[] { "d" } }, false),
                 })
        {
            var payload = Vps.Payload();
            payload["aud"] = aud;
            var token = JosePresentation.ParseJosePresentation(Token("vp+jwt", payload));
            if (matches) Verify(token, Domain("d"));
            else Rejects(() => Verify(token, Domain("d")), "does not match expected domain");
        }
    }

    // ---- validity window ---------------------------------------------------------

    private static byte[][] Windowed(DateTime? from, DateTime? until)
    {
        var contents = Vps.Contents();
        // validFrom/validUntil are not terms of the v2 context for a presentation.
        contents.Context = [V2, Examples];
        if (from != null) contents.ValidFrom = from.Value;
        if (until != null) contents.ValidUntil = until.Value;
        return [Wire(Vps.SignedJson(contents)), Wire(Vps.SignedJwt(contents)), Wire(Vps.SignedJose(contents))];
    }

    private static void Check(byte[][] forms, string? error, int leeway = 0)
    {
        foreach (var form in forms)
        {
            Action parse = () => Presentation.ParsePresentation(form, PresentationOpts.WithCheckExpiration(),
                PresentationOpts.WithLeeway(TimeSpan.FromSeconds(leeway)));
            if (error == null) parse();
            else Rejects(parse, error);
        }
    }

    [Fact]
    public void ValidityWindowAndLeeway() // VP-131, 134 to 138
    {
        var now = DateTime.UtcNow;
        var early = Windowed(now.AddSeconds(20), null);
        foreach (var form in early) Presentation.ParsePresentation(form); // not requested, not checked
        Check(early, "not valid");
        Check(early, null, leeway: 60);
        Check(Windowed(now.AddMinutes(5), null), "not valid", leeway: 30);
        var late = Windowed(null, now.AddSeconds(-20));
        Check(late, "expired");
        Check(late, null, leeway: 60);
        Check(late, "expired", leeway: -60);
        Assert.Equal(TimeSpan.Zero, Presentation.GetOptions(PresentationOpts.WithLeeway(TimeSpan.FromHours(-1))).Leeway);
    }

    [Fact]
    public void Jwt11TokenWindow() // VP-132, 133
    {
        var check = PresentationOpts.WithCheckExpiration();
        string With(string claim, long value) => Token("JWT", new Dictionary<string, object>
        {
            ["vp"] = Vps.Payload(), [claim] = value,
        });
        Rejects(() => JwtPresentation.ParseJwtPresentation(With("exp", Unix(-60)), check), "expired");
        Rejects(() => JwtPresentation.ParseJwtPresentation(With("nbf", Unix(600)), check), "not valid before");
        JwtPresentation.ParseJwtPresentation(With("exp", Unix(600)), check);
        JwtPresentation.ParseJwtPresentation(With("nbf", Unix(-60)), check);
        Verify(JwtPresentation.ParseJwtPresentation(With("exp", Unix(-60)))); // only with the option
    }

    [Theory] // VP-139, 140
    [InlineData("validFrom", 5, "failed to parse validFrom")]
    [InlineData("validUntil", "tomorrow", "failed to parse validUntil")]
    public void MalformedDates(string member, object value, string error)
    {
        var payload = Vps.Payload();
        payload[member] = value;
        Rejects(() => Parsed(payload, PresentationOpts.WithCheckExpiration()), error);
    }

    // ---- embedded credentials ------------------------------------------------------

    private static byte[] Carrying(object credentials)
    {
        var payload = Vps.Payload();
        payload["verifiableCredential"] = credentials;
        return JsonSerializer.SerializeToUtf8Bytes(payload);
    }

    private static object Tampered()
    {
        var node = JsonNode.Parse(Fixture.SignedJson().GetContents())!;
        node["credentialSubject"]!["name"] = "Mallory";
        return node;
    }

    private static PresentationOpt Validate(params CredentialOpt[] opts) => PresentationOpts.WithVCValidation(opts);

    [Fact]
    public void EmbeddedCredentials() // VP-141, 142, 143, 144, 148
    {
        JsonPresentation.ParseJsonPresentation(Carrying(new[] { Tampered() }));
        var good = Fixture.SignedJson().Serialize();
        JsonPresentation.ParseJsonPresentation(Carrying(new[] { good }), Vps.Resolver, Validate());
        JsonPresentation.ParseJsonPresentation(Carrying(good), Vps.Resolver, Validate());
        Rejects(() => JsonPresentation.ParseJsonPresentation(Carrying(Tampered()), Vps.Resolver, Validate()),
            "credential at index 0");
        Rejects(() => JsonPresentation.ParseJsonPresentation(Carrying(new[] { good, Tampered() }), Vps.Resolver, Validate()),
            "credential at index 1");
        Rejects(() => JsonPresentation.ParseJsonPresentation(Carrying(good), Vps.Resolver,
            Validate(CredentialOpts.WithSchemaValidation())), "credentialSchema is required");
    }

    [Fact]
    public void EmbeddedCredentials_GetTheResolverAndLeeway() // VP-145, 146, 147
    {
        var contents = Fixture.Contents();
        contents.ValidUntil = DateTime.UtcNow.AddSeconds(-20);
        var wire = Carrying(Fixture.SignedJson(contents).Serialize());
        var check = Validate(CredentialOpts.WithCheckExpiration());
        Rejects(() => JsonPresentation.ParseJsonPresentation(wire, Vps.Resolver, check), "expired");
        var leeway = PresentationOpts.WithLeeway(TimeSpan.FromSeconds(60));
        JsonPresentation.ParseJsonPresentation(wire, Vps.Resolver, leeway, check);
        Rejects(() => JsonPresentation.ParseJsonPresentation(wire, Vps.Resolver, leeway,
            Validate(CredentialOpts.WithCheckExpiration(), CredentialOpts.WithLeeway(TimeSpan.Zero))), "expired");
        // A vc resolver passed explicitly wins over the presentation's.
        var nobody = CredentialOpts.WithResolver(new StaticDidResolver());
        Rejects(() => JsonPresentation.ParseJsonPresentation(wire, Vps.Resolver, Validate(nobody)), "unknown did");
    }

    [Fact]
    public void EmbeddedCredentials_Errors() // VP-149, 150, 151
    {
        foreach (var none in new object?[] { null, Array.Empty<object>() })
        {
            Rejects(() => JsonPresentation.ParseJsonPresentation(Carrying(none!), Vps.Resolver, Validate()),
                "credential input is nil");
        }
        Rejects(() => JsonPresentation.ParseJsonPresentation(Carrying(new object?[] { null }), Validate()), "index 0 is nil");
        Rejects(() => JsonPresentation.ParseJsonPresentation(Carrying(new[] { "junk" }), Validate()),
            "failed to parse credential at index 0");
        var good = Fixture.SignedJson().Serialize();
        foreach (var (member, value) in new (string, object?)[]
                 {
                     ("type", null), ("type", 5), ("@context", new object[] { 5 }), ("validFrom", "soon"),
                 })
        {
            var payload = Vps.Payload();
            payload["verifiableCredential"] = good;
            payload[member] = value;
            Rejects(() => Parsed(payload, Vps.Resolver, Validate()), "failed to parse presentation contents");
        }
    }

    // ---- accessors and defaults ------------------------------------------------------

    [Fact]
    public void AccessorsAndDefaults() // VP-153, 154, 155, 156, 157
    {
        var json = Vps.SignedJson();
        Assert.Equal("DataIntegrityProof", json.ExtractField("proof.type"));
        Assert.Null(json.ExtractField("proof.nope"));
        Assert.Null(json.ExtractField("holder.id"));
        Assert.Null(json.ExtractField("@context.0"));
        Assert.Equal(["JSON", "JWT", "JOSE"], new IPresentation[] { json, Vps.SignedJwt(), Vps.SignedJose() }.Select(v => v.GetType()));

        var options = Presentation.GetOptions(PresentationOpts.WithBaseUrl("http://base"),
            PresentationOpts.WithVerificationMethodKey("key-2"), PresentationOpts.WithVerificationMethodKey(""));
        Assert.Null(options.Resolver);
        Assert.Equal("http://base", options.DidBaseUrl);
        Assert.Equal("key-2", options.VerificationMethodKey);

        // No resolver: the HTTP one is built on that base URL, behind the SDK's guard against internal hosts.
        Rejects(() => json.Verify(PresentationOpts.WithBaseUrl("http://127.0.0.1:1")), "127.0.0.1");
        Rejects(() => Fixture.SignedJwt().Verify(CredentialOpts.WithBaseUrl("http://127.0.0.1:1")), "127.0.0.1");

        foreach (var pin in new[] { "key-1", "#key-1", Fixture.Issuer + "#key-1" })
        {
            var vp = Vps.SignedJwt(Vps.Contents(Fixture.Issuer), K1, PresentationOpts.WithVerificationMethodKey(pin));
            Verify(vp);
        }
    }
}
