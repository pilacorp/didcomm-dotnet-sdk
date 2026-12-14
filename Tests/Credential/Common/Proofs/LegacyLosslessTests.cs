using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.JsonMap;
using Xunit;
using static Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs.GoProofFixtures;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs;

/// <summary>
/// Go main efc0bc9 (#236): legacy hex and JsonWebSignature2020 canonicalize losslessly (an undefined term is an error);
/// Hash() stays lenient; a 65-byte hex signature needs v in 0, 1, 27, 28; JWS2020 and JwtProof2020 signatures decode
/// strictly. Expected values are what Go main printed for the same inputs.
/// </summary>
public class LegacyLosslessTests
{
    private const string SecpVm = Issuer + "#secp";
    private static readonly string[] V1 = ["https://www.w3.org/2018/credentials/v1"];
    private static readonly string[] V2WithExamples =
        ["https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/examples/v2"];

    private static Dictionary<string, object?> Body(string[] context, string cccd) => new()
    {
        ["@context"] = context,
        ["type"] = new[] { "VerifiableCredential" },
        ["issuer"] = "did:example:issuer",
        ["credentialSubject"] = new Dictionary<string, object?> { ["id"] = "did:example:subject", ["cccd"] = cccd },
    };

    private static JsonMap WithHexProof(Dictionary<string, object?> body, byte[] digest)
    {
        var proof = new Dictionary<string, object?>
        {
            ["type"] = "DataIntegrityProof", ["cryptosuite"] = "ecdsa-rdfc-2019", ["created"] = "2026-01-01T00:00:00Z",
            ["verificationMethod"] = SecpVm, ["proofPurpose"] = "assertionMethod",
            ["proofValue"] = Hex(EcdsaSigner.Sign(digest, SecpHex)),
        };
        return Parse(JsonSerializer.Serialize(new Dictionary<string, object?>(body) { ["proof"] = proof }));
    }

    private static JsonMap WithCccd(JsonMap map, string cccd)
    {
        var node = JsonNode.Parse(map.ToJSON())!.AsObject();
        node["credentialSubject"]!["cccd"] = cccd;
        return Parse(node.ToJsonString());
    }

    // Go TestVerifyECDSA_LegacyHex_RejectsUndefinedTerm: cccd is not defined by credentials/v1, so the old lossy bytes
    // cover neither the original nor an edited value.
    [Fact]
    public void LegacyHex_UndefinedTerm_IsNotVerified()
    {
        var lossy = Canonicalizer.ComputeDigest(Canonicalizer.CanonicalizeDocument(Body(V1, "001200000001")));
        var signed = WithHexProof(Body(V1, "001200000001"), lossy);
        foreach (var map in new[] { signed, WithCccd(signed, "999999999999") })
        {
            var e = Assert.Throws<InvalidOperationException>(() => map.VerifyProof(Resolver()));
            Assert.Contains("absolute IRI", e.Message);
        }
    }

    // Go TestVerifyECDSA_LegacyHex_DefinedTermsStillVerify
    [Fact]
    public void LegacyHex_DefinedTerms_StillVerify()
    {
        var body = Body(V2WithExamples, "001200000001");
        var signed = WithHexProof(body, Parse(JsonSerializer.Serialize(body)).LegacyHexCanonicalize());
        Assert.True(signed.VerifyProof(Resolver()));
        Assert.False(WithCccd(signed, "999999999999").VerifyProof(Resolver()));
    }

    // Go TestCanonicalizeDocumentLossless_*: same bytes (as printed by Go main) when nothing is dropped.
    [Fact]
    public void Lossless_SameBytesWhenNothingDropped_ErrorsOtherwise()
    {
        const string expected =
            "<did:example:subject> <https://www.w3.org/ns/credentials/examples#cccd> \"001200000001\" .\n" +
            "_:c14n0 <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://www.w3.org/2018/credentials#VerifiableCredential> .\n" +
            "_:c14n0 <https://www.w3.org/2018/credentials#credentialSubject> <did:example:subject> .\n" +
            "_:c14n0 <https://www.w3.org/2018/credentials#issuer> <did:example:issuer> .\n";
        Assert.Equal(expected, Encoding.UTF8.GetString(Canonicalizer.CanonicalizeDocument(Body(V2WithExamples, "001200000001"), lossless: true)));
        Assert.Equal(expected, Encoding.UTF8.GetString(Canonicalizer.CanonicalizeDocument(Body(V2WithExamples, "001200000001"))));

        var e = Assert.Throws<InvalidOperationException>(() => Canonicalizer.CanonicalizeDocument(Body(V1, "001200000001"), lossless: true));
        Assert.Contains("invalid property", e.Message);
    }

    // Go keeps CanonicalizeDocument lax for Hash() (digests anchored on chain): cccd is dropped, so an edit gives the same digest.
    [Fact]
    public void Hash_StaysLenient()
    {
        var a = Parse(JsonSerializer.Serialize(Body(V1, "001200000001")));
        var b = Parse(JsonSerializer.Serialize(Body(V1, "999999999999")));
        Assert.Equal(a.CanonicalizeFull(), b.CanonicalizeFull());
        Assert.Equal(a.CredentialDigest(), b.CredentialDigest());
        Assert.Throws<InvalidOperationException>(() => a.LegacyHexCanonicalize());
    }

    // Go ECDSAVerifySignature: only 0, 1, 27, 28 at byte 64 (Go main printed ok for those, the error text for the rest).
    [Theory]
    [InlineData("00", true)]
    [InlineData("01", true)]
    [InlineData("1b", true)]
    [InlineData("1c", true)]
    [InlineData("02", false)]
    [InlineData("1a", false)]
    [InlineData("1d", false)]
    [InlineData("63", false)]
    [InlineData("ff", false)]
    public void LegacyHex_RecoveryByte(string v, bool valid)
    {
        var node = JsonNode.Parse(Signed("legacySecp").GetProperty("doc").GetRawText())!.AsObject();
        var value = node["proof"]!["proofValue"]!.GetValue<string>();
        Assert.Equal(130, value.Length);
        node["proof"]!["proofValue"] = value[..128] + v;
        var map = Parse(node.ToJsonString());
        if (valid)
        {
            Assert.True(map.VerifyProof(Resolver()));
            return;
        }
        var e = Assert.Throws<InvalidOperationException>(() => map.VerifyProof(Resolver()));
        Assert.Equal($"invalid signature recovery byte: got {Convert.ToInt32(v, 16)}, want 0, 1, 27 or 28", e.Message);
    }

    // The same bytes in every other spelling of the last base64url character: Go (Strict) refuses all of them.
    [Theory]
    [InlineData("jwsRS256", "jws", 15)]
    [InlineData("jwtProof65", "jwt", 3)]
    [InlineData("jwtProof64kid", "jwt", 15)]
    public void Signature_OnlyTheCanonicalSpellingVerifies(string fixture, string member, int spellings)
    {
        var doc = Signed(fixture).GetProperty("doc").GetRawText();
        Assert.True(Parse(doc).VerifyProof(Resolver()));

        var token = JsonNode.Parse(doc)!["proof"]![member]!.GetValue<string>();
        var sig = token[(token.LastIndexOf('.') + 1)..];
        var bytes = U.RawUrlDecode(sig);
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        var respelled = alphabet.Select(c => sig[..^1] + c).Where(c => c != sig && U.RawUrlDecode(c).SequenceEqual(bytes)).ToList();
        Assert.Equal(spellings, respelled.Count);
        foreach (var alt in respelled)
        {
            var node = JsonNode.Parse(doc)!.AsObject();
            node["proof"]![member] = token[..^sig.Length] + alt;
            Assert.Throws<InvalidOperationException>(() => Parse(node.ToJsonString()).VerifyProof(Resolver()));
        }
    }
}
