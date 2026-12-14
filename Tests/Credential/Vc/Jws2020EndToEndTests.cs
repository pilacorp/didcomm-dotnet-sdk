using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Pila.CredentialSdk.DidComm.Credential.Common.Signers;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using Xunit;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Vc;

/// <summary>
/// Go vc/jws2020_e2e_test.go (main efc0bc9, #236) plus the sides it cannot see: a credential Go main signed
/// (RS256, key below) verifies here, and a claim no @context defines is neither signed nor verified.
/// </summary>
public class Jws2020EndToEndTests
{
    private const string Did = "did:example:jws-issuer";

    private const string CredentialJson = """
        {"@context":["https://www.w3.org/ns/credentials/v2",{"@vocab":"https://example.org/vocab#"}],
         "id":"urn:uuid:jws-e2e-001","type":["VerifiableCredential","IdentityCredential"],"issuer":"did:example:jws-issuer",
         "validFrom":"2026-01-01T00:00:00Z","credentialSubject":{"id":"did:example:subject","name":"Nguyen Van A"}}
        """;

    // Signed by Go main (jsonmap.AddJWSProof with a fresh 2048-bit RSA key); the key's public half follows.
    private const string GoSigned = """{"@context":["https://www.w3.org/ns/credentials/v2",{"@vocab":"https://example.org/vocab#"}],"credentialSubject":{"id":"did:example:subject","name":"Nguyen Van A"},"id":"urn:uuid:jws-e2e-001","issuer":"did:example:jws-issuer","proof":{"created":"2026-12-10T03:19:07Z","jws":"eyJhbGciOiJSUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19..SMN-Zb_j48HMSZ3raqTBsliMh_hwZ_j-MHf5YJwKuV5JMYDjWlS2Znl70y016i0rbvOtGekPe__ROMQSpdNFW8B6DmuU6zRoWtzSrooQkos24TM4BEyk3tHkIXH0NT1UwdqbAcXDzhaxuCyzcUSX8YVMO7FJNlk-5wBSTF4DLwbsH0md8Be2AUZja8X5GdaDUBqT6vDSzkGoX4kSn_TYtLz21LvnVCTI4SHoJM3X8Km0kmsIegKctyLtrzHMmUxWc5F852Nbb4WWgG5_q7KN1ck-XfPIZleCs2I3DV3_m0KfcL0zjQ_gb1wHFriN2m4Oh4Gf8yJmlmO-0DKvdvMgPA","proofPurpose":"assertionMethod","type":"JsonWebSignature2020","verificationMethod":"did:example:jws-issuer#key-1"},"type":["VerifiableCredential","IdentityCredential"],"validFrom":"2026-01-01T00:00:00Z"}""";
    private const string GoN = "2W5qGHX-xRDg3wuOKnGPd0NZvQIogNMOFpODMH-CHRkuycvOCh-Q2TzwjNv7tCqErCDEqjuqSsBY08yAoWLKb481Dvvg2rOjJDdhk2ykWv7lxhBXXXxJshCHtYxvAY6XgoU0VLpfm4QM8EgBc5drEopd3iAARJrWjUieO7DrxnQvn2YHCMoBrT0SXMjQz9ohK09tUtyHYpIPc_3cwchaa1cp0V-z_oBHFpXS13tuRJEHs8F-0-OaFd7APqvkKSTr0GhtFGMNwoSeu_jCC7ExVKqVwJoD0KezynpDQferXTl1syeZayMixtzZesOM4dBkYAzFHa4chj9ERECEAFXBuQ";
    private const string GoE = "AQAB";

    private static RSA GoKey()
    {
        var rsa = RSA.Create();
        rsa.ImportParameters(new RSAParameters { Modulus = U.Base64UrlDecode(GoN), Exponent = U.Base64UrlDecode(GoE) });
        return rsa;
    }

    private static CredentialOpt ResolverFor(RSA key) => CredentialOpts.WithResolver(new StaticDidResolver(
        VerificationMethodBuilder.NewDidDocument(Did, VerificationMethodBuilder.NewRsaVm(Did, "key-1", key))));

    private static JsonCredential Parse(string json) => JsonCredential.ParseJsonCredential(Encoding.UTF8.GetBytes(json));

    private static string Issue(RSA key, string json = CredentialJson)
    {
        var c = Parse(json);
        c.Data.AddJwsProof(new RsaProvider(key, "RS256").Sign, Did + "#key-1", "assertionMethod");
        return Encoding.UTF8.GetString(c.GetContents());
    }

    private static string Edit(string json, Action<JsonObject> edit)
    {
        var node = JsonNode.Parse(json)!.AsObject();
        edit(node);
        return node.ToJsonString();
    }

    [Fact]
    public void IssueAndVerify()
    {
        using var key = RSA.Create(2048);
        var signed = Issue(key);
        Parse(signed).Verify(ResolverFor(key));
    }

    [Fact]
    public void GoSignedCredential_Verifies()
    {
        using var key = GoKey();
        Parse(GoSigned).Verify(ResolverFor(key));
    }

    [Fact]
    public void Tampered_IsRejected()
    {
        using var key = GoKey();
        var tampered = Edit(GoSigned, d => d["credentialSubject"]!["name"] = "Someone Else");
        Assert.ThrowsAny<Exception>(() => Parse(tampered).Verify(ResolverFor(key)));
    }

    [Fact]
    public void WrongKey_IsRejected()
    {
        using var other = RSA.Create(2048);
        Assert.ThrowsAny<Exception>(() => Parse(GoSigned).Verify(ResolverFor(other)));
    }

    // Go: only the canonical base64url spelling of the signature may verify (the last character of a 256-byte
    // signature has 2 spare bits, so 3 other spellings decode to the same bytes).
    [Fact]
    public void NonCanonicalSignature_IsRejected()
    {
        using var key = GoKey();
        var jws = JsonNode.Parse(GoSigned)!["proof"]!["jws"]!.GetValue<string>();
        var sig = jws[(jws.LastIndexOf('.') + 1)..];
        var want = U.RawUrlDecode(sig);
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        var respelled = alphabet.Select(c => sig[..^1] + c).Where(c => c != sig && U.RawUrlDecode(c).SequenceEqual(want)).ToList();
        Assert.NotEmpty(respelled);
        foreach (var alt in respelled)
        {
            var edited = Edit(GoSigned, d => d["proof"]!["jws"] = jws[..^sig.Length] + alt);
            Assert.ThrowsAny<Exception>(() => Parse(edited).Verify(ResolverFor(key)));
        }
    }

    // Go main refuses to sign a document with a term no @context defines (cccd is not in credentials/v1), and
    // a proof made over the lossy bytes does not verify: the claim was never signed. Other bytes stay the same.
    [Fact]
    public void UndefinedTerm_IsNeitherSignedNorVerified()
    {
        const string undefined = """
            {"@context":["https://www.w3.org/2018/credentials/v1"],"type":["VerifiableCredential"],"issuer":"did:example:jws-issuer",
             "credentialSubject":{"id":"did:example:subject","cccd":"001200000001"}}
            """;
        using var key = RSA.Create(2048);
        var c = Parse(undefined);
        var e = Assert.Throws<InvalidOperationException>(
            () => c.Data.AddJwsProof(new RsaProvider(key, "RS256").Sign, Did + "#key-1", "assertionMethod"));
        Assert.Contains("absolute IRI", e.Message);
        Assert.False(c.Data.ContainsKey("proof"));

        // What .NET v1.14.1 signed: the lenient bytes, with cccd dropped. Altering cccd must not go unnoticed.
        var map = c.Data;
        var header = Pila.CredentialSdk.DidComm.Credential.Common.JsonMap.JwsDetached.EncodeHeader("RS256");
        var lenient = Pila.CredentialSdk.DidComm.Credential.Common.Crypto.Canonicalizer.ComputeDigest(
            Pila.CredentialSdk.DidComm.Credential.Common.Crypto.Canonicalizer.CanonicalizeDocument(
                JsonSerializer.Deserialize<Dictionary<string, object?>>(undefined)!));
        var signature = key.SignData(
            Pila.CredentialSdk.DidComm.Credential.Common.JsonMap.JwsDetached.SigningInput(header, lenient),
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var forged = Edit(undefined, d => d["proof"] = new JsonObject
        {
            ["type"] = "JsonWebSignature2020", ["created"] = "2026-01-01T00:00:00Z", ["proofPurpose"] = "assertionMethod",
            ["verificationMethod"] = Did + "#key-1", ["jws"] = header + ".." + U.Base64UrlEncode(signature),
        });
        foreach (var cccd in new[] { "001200000001", "999999999999" })
        {
            var withClaim = Edit(forged, d => d["credentialSubject"]!["cccd"] = cccd);
            var refused = Assert.Throws<InvalidOperationException>(() => Parse(withClaim).Verify(ResolverFor(key)));
            Assert.Contains("absolute IRI", refused.Message);
        }
    }
}
