using System.Text;
using System.Text.Json;
using Newtonsoft.Json.Linq;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Xunit;
using static Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs.GoProofFixtures;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs;

/// <summary>Decisions of go-credential-sdk v1.14.1 on inputs where .NET once differed.</summary>
public class GoAuditTests
{
    // Go's base64url decoders skip line breaks, strict or not.
    [Theory]
    [InlineData("secp", "jws")]
    [InlineData("jwsRS256", "jws")]
    [InlineData("sdDerived", "proofValue")]
    public void LineBreakInSignature_IsAcceptedAsByGo(string name, string field)
    {
        var doc = JObject.Parse(Signed(name).GetProperty("doc").GetRawText());
        var proof = (JObject)doc["proof"]!;
        var value = (string)proof[field]!;
        proof[field] = value.Insert(value.Length - 10, "\r\n");

        Assert.True(Parse(doc.ToString()).VerifyProof(Resolver()));
    }

    // credentials/v2 nulls the context inside verifiableCredential, so Go rejects an embedded VC that relies on
    // terms of the presentation ("invalid property").
    [Fact]
    public void EmbeddedCredential_DoesNotInheritThePresentationContext()
    {
        const string vp = """
            {"@context":["https://www.w3.org/ns/credentials/v2",{"@vocab":"https://e.org/v#"}],
             "type":"VerifiablePresentation","holder":"did:example:h",
             "verifiableCredential":[{"@context":["https://www.w3.org/ns/credentials/v2"],"id":"urn:uuid:1",
               "type":["VerifiableCredential"],"issuer":"did:example:i",
               "credentialSubject":{"id":"did:example:s"},"custom":"x"}]}
            """;
        var doc = JsonSerializer.Deserialize<Dictionary<string, object?>>(vp)!;

        var error = Assert.Throws<InvalidOperationException>(() => Canonicalizer.CanonicalizeWithoutProof(doc));
        Assert.Contains("invalid property", error.Message);
    }

    // Go encodes an empty signature list as CBOR null: a proof with nothing selectively disclosed.
    [Theory]
    [InlineData("nosel")]
    [InlineData("allmand")]
    public void SdProofWithoutSignatures_FromGo_VerifiesAndDerivesTheSameBytes(string name)
    {
        var vectors = JsonDocument.Parse(File.ReadAllText(
            Path.Combine(AppContext.BaseDirectory, "Credential/Common/Proofs/go-sd-empty.json"))).RootElement.GetProperty(name);
        var baseDoc = Parse(vectors.GetProperty("base").GetString()!);
        var goDerived = Parse(vectors.GetProperty("derived").GetString()!);
        var resolver = new StaticDidResolver(VerificationMethodBuilder.NewDidDocument("did:example:issuer",
            VerificationMethodBuilder.NewP256Vm("did:example:issuer", "k", P256Public(P256Hex))));

        Assert.True(baseDoc.VerifyProof(resolver));
        Assert.True(goDerived.VerifyProof(resolver));
        Assert.Equal(goDerived.Proofs()[0].ProofValue, baseDoc.DeriveEcdsaSd([]).Proofs()[0].ProofValue);
    }

    private static ECPublicKeyParameters P256Public(string privateKeyHex)
    {
        var curve = SecNamedCurves.GetByName("secp256r1");
        var domain = new ECDomainParameters(curve.Curve, curve.G, curve.N, curve.H);
        return new ECPublicKeyParameters("EC", domain.G.Multiply(new BigInteger(privateKeyHex, 16)).Normalize(), domain);
    }
}
