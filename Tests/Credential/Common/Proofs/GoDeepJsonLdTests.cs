using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Newtonsoft.Json.Linq;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto.Parameters;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using Pila.CredentialSdk.DidComm.Credential.Vp;
using Xunit;
using SdProof = Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.EcdsaSd;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs;

/// <summary>
/// A JSON-LD document nests as deep as Go reads one (10000 levels), on an ordinary thread, and one level more is
/// refused as Go refuses it. The expected values come from Go main (go-deep-vc.json and go-deep-vp.json are signed
/// by it; the digests are what its processor gave for the same documents).
/// </summary>
public class GoDeepJsonLdTests
{
    private const string Issuer = "did:ex:iss";
    private const string PrivateKey = "1111111111111111111111111111111111111111111111111111111111111111";

    private static readonly StaticDidResolver Resolver = new(DidDocument.Parse("{\"@context\":null,\"id\":\"" + Issuer + "\",\"verificationMethod\":[{\"id\":\"" + Issuer + "#key-1\",\"type\":\"EcdsaSecp256k1VerificationKey2019\",\"controller\":\"" + Issuer + "\",\"publicKeyHex\":\"0x034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa\"}],\"authentication\":[\"" + Issuer + "#key-1\"],\"assertionMethod\":[\"" + Issuer + "#key-1\"],\"controller\":null,\"didDocumentMetadata\":null}"));

    private static byte[] Fixture(string name) =>
        File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Credential/Common/Proofs", name));

    // total: levels of the whole document (the root object is the first); shape: what fills credentialSubject.d
    private static string Credential(int total, string shape, bool secp256k1 = false)
    {
        var levels = total - 2;
        var inner = shape switch
        {
            "arr" => string.Concat(Enumerable.Repeat("[", levels)) + "1" + new string(']', levels),
            "id" => string.Concat(Enumerable.Repeat("{\"id\":\"urn:n:1\",\"k\":", levels)) + "1" + new string('}', levels),
            _ => string.Concat(Enumerable.Repeat("{\"k\":", levels)) + "1" + new string('}', levels),
        };
        return "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\",\"https://www.w3.org/ns/credentials/examples/v2\""
            + (secp256k1 ? ",\"https://w3id.org/security/suites/secp256k1-2019/v1\"" : "") + "],\"type\":[\"VerifiableCredential\"],\"issuer\":\""
            + Issuer + "\",\"credentialSubject\":{\"id\":\"did:ex:s\",\"d\":" + inner + "}}";
    }

    private static string Sum(byte[] bytes) => bytes.Length + ":" + Convert.ToHexString(SHA256.HashData(bytes))[..8].ToLowerInvariant();

    [Fact]
    public void GoSignedCredential_TenThousandLevels_Verifies()
    {
        var credential = Pila.CredentialSdk.DidComm.Credential.Vc.Credential.ParseCredential(Fixture("go-deep-vc.json"),
            CredentialOpts.WithVerifyProof(), CredentialOpts.WithResolver(Resolver));
        Assert.Equal("a2511788d99f62eb8d177da2026643592f6e25c8da87edf2d431326bb36f0e12", credential.Hash());
        Assert.Equal(20574, credential.GetContents().Length);
    }

    [Fact]
    public void GoSignedPresentation_TenThousandLevels_Verifies()
    {
        var presentation = Presentation.ParsePresentation(Fixture("go-deep-vp.json"),
            PresentationOpts.WithVerifyProof(), PresentationOpts.WithResolver(Resolver));
        Assert.Equal("JSON", presentation.GetType());
    }

    [Fact]
    public void CredentialSignedHere_TenThousandLevels_Verifies()
    {
        var credential = JsonCredential.ParseJsonCredential(Encoding.UTF8.GetBytes(Credential(10000, "arr", secp256k1: true)));
        credential.AddProofByKey(PrivateKey, CredentialOpts.WithResolver(Resolver));
        credential.Verify(CredentialOpts.WithVerifyProof(), CredentialOpts.WithResolver(Resolver));
        var reparsed = Pila.CredentialSdk.DidComm.Credential.Vc.Credential.ParseCredential(credential.GetContents(),
            CredentialOpts.WithVerifyProof(), CredentialOpts.WithResolver(Resolver));
        Assert.Equal(credential.Hash(), reparsed.Hash());
    }

    // Go: ParseCredential, GetContents (length:digest), CanonicalizeDocument, CanonicalizeDocumentLossless, Canonicalize.
    // The nodes of "obj" are blank nodes that all look alike: Go gives up on them ("too many interchangeable blank nodes").
    [Theory]
    [InlineData("arr", "20195:54d78a54", "328:8bfed239", "328:8bfed239", "372:fdb2aa37")]
    [InlineData("id", "210157:7a297213", "466:051de01b", "466:051de01b", "510:10bfe8a2")]
    [InlineData("obj", "60187:3ee95d4c", null, null, null)]
    public void TenThousandLevels_CanonicalizeAsGo(string shape, string contents, string? legacy, string? lossless, string? strict)
    {
        var raw = Encoding.UTF8.GetBytes(Credential(10000, shape));
        Assert.Equal(contents, Sum(Pila.CredentialSdk.DidComm.Credential.Vc.Credential.ParseCredential(raw).GetContents()));

        Dictionary<string, object?> Doc() => JsonSerializer.Deserialize<Dictionary<string, object?>>(raw, new JsonSerializerOptions { MaxDepth = 10000 })!;
        void Check(string? want, Func<byte[]> canonicalize)
        {
            if (want != null) Assert.Equal(want, Sum(canonicalize()));
            else Assert.Contains("too many interchangeable blank nodes", Assert.ThrowsAny<Exception>(canonicalize).Message);
        }
        Check(legacy, () => Canonicalizer.CanonicalizeDocument(Doc(), lossless: false));
        Check(lossless, () => Canonicalizer.CanonicalizeDocument(Doc(), lossless: true));
        Check(strict, () => Canonicalizer.CanonicalizeWithoutProof(Doc()));
    }

    [Fact]
    public void EcdsaSd_TenThousandLevels_DerivesAndVerifies()
    {
        var document = (JObject)SdJsonLd.ParseJson(Credential(10000, "arr"));
        var config = (JObject)SdJsonLd.ParseJson("{\"@context\":[\"https://www.w3.org/ns/credentials/v2\"],\"type\":\"DataIntegrityProof\",\"cryptosuite\":\"ecdsa-sd-2023\",\"created\":\"2026-01-01T00:00:00Z\",\"verificationMethod\":\"did:ex:iss#k\",\"proofPurpose\":\"assertionMethod\"}");
        var curve = SecNamedCurves.GetByName("secp256r1");
        var publicKey = new ECPublicKeyParameters(curve.G.Multiply(new Org.BouncyCastle.Math.BigInteger(PrivateKey, 16)).Normalize(),
            new ECDomainParameters(curve.Curve, curve.G, curve.N, curve.H));

        var baseProof = SdProof.CreateBaseProof(document, config, ["/issuer"], PrivateKey);
        SdProof.VerifyProof(document, config, baseProof, publicKey);
        var (reveal, derived) = SdProof.DeriveProof(document, baseProof, ["/credentialSubject/id"]);
        SdProof.VerifyProof(reveal, config, derived, publicKey);
    }

    // Go: a credential of 10000 levels parses ("credential is missing issuer" is the next check), one of 10001 does not.
    [Fact]
    public void OneLevelOverGosLimit_IsRefusedAsGoRefusesIt()
    {
        var atLimit = Encoding.UTF8.GetBytes(Credential(10000, "arr"));
        var over = Encoding.UTF8.GetBytes(Credential(10001, "arr"));
        Pila.CredentialSdk.DidComm.Credential.Vc.Credential.ParseCredential(atLimit);

        var e = Assert.Throws<ArgumentException>(() => Pila.CredentialSdk.DidComm.Credential.Vc.Credential.ParseCredential(over));
        Assert.Equal("failed to parse credential: not a valid JSON, SD-JWT, or JWT credential", e.Message);
        Assert.Throws<ArgumentException>(() => JsonCredential.ParseJsonCredential(over));

        // A presentation of the same depths (the credential array stands one level below the root).
        string Deep(int levels) => "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\"],\"type\":[\"VerifiablePresentation\"],\"holder\":\"did:ex:iss\",\"verifiableCredential\":"
            + string.Concat(Enumerable.Repeat("[", levels)) + "1" + new string(']', levels) + "}";
        Presentation.ParsePresentation(Encoding.UTF8.GetBytes(Deep(9999)));
        Assert.Equal("failed to parse presentation", Assert.Throws<ArgumentException>(() => Presentation.ParsePresentation(Encoding.UTF8.GetBytes(Deep(10000)))).Message);
    }
}
