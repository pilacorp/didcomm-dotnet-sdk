using Newtonsoft.Json.Linq;
using Xunit;
using Sd = Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.EcdsaSd;

namespace Pila.CredentialSdk.DidComm.Tests.Interop;

/// <summary>
/// An ecdsa-sd-2023 credential issued by go-credential-sdk (ecdsasd.CreateBaseProof / DeriveProof, W3C example
/// issuer key) whose subject holds 0.5, 0.1, 1e20 (written by Go as a 21-digit integer, read by Newtonsoft as a
/// BigInteger), 9007199254740993 (Go float64: ...992), 42 and true. .NET must verify both proofs.
/// </summary>
public class GoSdNumbersFixtureTests
{
    private const string Fixture = """
        {"baseProofValue":"u2V0AhVhAAdjw9r_g31HzWfAI2SYPB88axlc6qgSbCIgsWyhBp0FVAL3aOGTHrm0PVIJsFL0YUx2NHbf_3ZXoyBoOqECZ81gjgCQDu7ebWP7el5VlRJLGOSjM32w_W7_RmdZGFqLa6SLyuJ9YIEQanqAyED5KrbOKzwxgQmfaOQlIzt378pvdthIEi3S8iFhA8HufhtknYTwzA1e2ZVQkNRJscAo92hZPmo_Ilqvi7eMyJziYV5Cch9un07WhQhFzfEVorxvFrZHQpg6lq3MHLFhAmR3z-XtddkwYKeN9pU-s_UBFHtwRgTDPzPgFkfW5UdxUVJBraM9nIm72CdiGOGNJt-5YK3J67JI3xtLZuuK1sFhAl2jT1pJ0DUlFWGkIVLJgUh5GuartVTtTdfptVVZffFYDCfPQJkfwG7NB3TBpXqOcM9cguGT41xXnPU4lbNWTQFhABWSUL6QT7sSnUtCMQiCYQnD6-u8C-MJKwzJHRU5O2LsOSpxTnzSpayRX-G9Tmu5ID4DDkrvmDov8INbO_RM96lhAjj4CeGN425IFz0LUYsaAow7MIMMX3QkS_wc7nOPu6SEG6WhCbaJSusKaYIw1-3COZnbIQMTzXbx6sPdh1vBt2VhATiyf5otfAinw0EKuN1TQlVulf4CTRQOGEYzV8lxY24krXiUfcB_MdhaP1M-mmKXKpr29EWT7ZWMTm1zA_2j1ZFhAkIB1eUWWsstuuafdxL5EibIzuAhtAMRh6h--rjD5rBduv1F6M0SGHVPBSO-P3ZAJFoA6Ti43_v0g7xwKJqGm_lhAcT9phIS64ACw6Msj1uemOhJGIJXqggfTBNuhKJd3BbhIZjPiu-8iITlVOzTsw4bg8X3QL9_W0xnbJw6NcTzwRYFnL2lzc3Vlcg","derivedProofValue":"u2V0BhVhAAdjw9r_g31HzWfAI2SYPB88axlc6qgSbCIgsWyhBp0FVAL3aOGTHrm0PVIJsFL0YUx2NHbf_3ZXoyBoOqECZ81gjgCQDu7ebWP7el5VlRJLGOSjM32w_W7_RmdZGFqLa6SLyuJ-EWECZHfP5e112TBgp432lT6z9QEUe3BGBMM_M-AWR9blR3FRUkGtoz2cibvYJ2IY4Y0m37lgrcnrskjfG0tm64rWwWECXaNPWknQNSUVYaQhUsmBSHka5qu1VO1N1-m1VVl98VgMJ89AmR_Abs0HdMGleo5wz1yC4ZPjXFec9TiVs1ZNAWECOPgJ4Y3jbkgXPQtRixoCjDswgwxfdCRL_Bzuc4-7pIQbpaEJtolK6wppgjDX7cI5mdshAxPNdvHqw92HW8G3ZWECQgHV5RZayy265p93EvkSJsjO4CG0AxGHqH76uMPmsF26_UXozRIYdU8FI74_dkAkWgDpOLjf-_SDvHAomoab-oIIDBQ","document":{"@context":["https://www.w3.org/ns/credentials/v2","https://www.w3.org/ns/credentials/examples/v2"],"credentialSubject":{"answer":42,"beyondSafe":9007199254740992,"big":100000000000000000000,"flag":true,"half":0.5,"id":"did:example:subject","tenth":0.1},"id":"urn:uuid:5c1f0e2a-0000-4000-8000-00000000sd01","issuer":"did:key:zDnaepBuvsQ8cpsWrVKw8fbpGpvPeNSjVPTWoq6cRqaYzBKVP","type":["VerifiableCredential"],"validFrom":"2025-01-01T00:00:00Z"},"proofConfig":{"@context":["https://www.w3.org/ns/credentials/v2","https://www.w3.org/ns/credentials/examples/v2"],"created":"2023-08-15T23:36:38Z","cryptosuite":"ecdsa-sd-2023","proofPurpose":"assertionMethod","type":"DataIntegrityProof","verificationMethod":"did:key:zDnaepBuvsQ8cpsWrVKw8fbpGpvPeNSjVPTWoq6cRqaYzBKVP#zDnaepBuvsQ8cpsWrVKw8fbpGpvPeNSjVPTWoq6cRqaYzBKVP"},"revealDoc":{"@context":["https://www.w3.org/ns/credentials/v2","https://www.w3.org/ns/credentials/examples/v2"],"credentialSubject":{"beyondSafe":9007199254740992,"big":100000000000000000000,"half":0.5,"id":"did:example:subject"},"id":"urn:uuid:5c1f0e2a-0000-4000-8000-00000000sd01","issuer":"did:key:zDnaepBuvsQ8cpsWrVKw8fbpGpvPeNSjVPTWoq6cRqaYzBKVP","type":["VerifiableCredential"]}}
        """;

    private static readonly JObject F = (JObject)Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.SdJsonLd.ParseJson(Fixture);
    private static JObject Doc(string name) => (JObject)F[name]!.DeepClone();
    private static string Str(string name) => F[name]!.Value<string>()!;
    private static Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters IssuerPub() =>
        Sd.P256PubFromMultibase("zDnaepBuvsQ8cpsWrVKw8fbpGpvPeNSjVPTWoq6cRqaYzBKVP");

    [Fact]
    public void GoBaseProof_Verifies() =>
        Sd.VerifyProof(Doc("document"), Doc("proofConfig"), Str("baseProofValue"), IssuerPub());

    [Fact]
    public void GoDerivedProof_RevealingNumbers_Verifies() =>
        Sd.VerifyProof(Doc("revealDoc"), Doc("proofConfig"), Str("derivedProofValue"), IssuerPub());

    [Fact]
    public void DotNetDerivedFromGoBase_Verifies()
    {
        var (reveal, derived) = Sd.DeriveProof(Doc("document"), Str("baseProofValue"),
            new[] { "/credentialSubject/half", "/credentialSubject/tenth", "/credentialSubject/big" });
        Sd.VerifyProof(reveal, Doc("proofConfig"), derived, IssuerPub());
    }

    [Fact]
    public void TamperedNumber_Fails()
    {
        var reveal = Doc("revealDoc");
        reveal["credentialSubject"]!["half"] = 0.25;
        Assert.ThrowsAny<Exception>(() => Sd.VerifyProof(reveal, Doc("proofConfig"), Str("derivedProofValue"), IssuerPub()));
    }

    // The same Go credentials through JsonMap.VerifyProof (ecdsa-sd-2023 is part of the proof dispatch), numbers and all.
    [Theory]
    [InlineData("document", "baseProofValue")]
    [InlineData("revealDoc", "derivedProofValue")]
    public void GoCredentials_VerifyThroughJsonMap(string document, string proofValue)
    {
        var doc = Doc(document);
        var proof = Doc("proofConfig");
        proof.Remove("@context");
        proof["proofValue"] = Str(proofValue);
        doc["proof"] = proof;
        var map = System.Text.Json.JsonSerializer.Deserialize<Pila.CredentialSdk.DidComm.Credential.Common.JsonMap.JsonMap>(
            doc.ToString(Newtonsoft.Json.Formatting.None), Pila.CredentialSdk.DidComm.Credential.Common.Util.GoShape.Deep)!;
        var vm = Doc("proofConfig")["verificationMethod"]!.Value<string>()!;
        var did = vm[..vm.IndexOf('#')];
        var resolver = new Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod.StaticDidResolver(
            Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod.VerificationMethodBuilder.NewDidDocument(did,
                Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod.VerificationMethodBuilder.NewP256Vm(did, vm[(vm.IndexOf('#') + 1)..], IssuerPub())));
        Assert.True(map.VerifyProof(resolver));
    }
}
