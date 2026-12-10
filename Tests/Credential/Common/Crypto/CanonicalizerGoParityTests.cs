using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Newtonsoft.Json.Linq;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Crypto;

/// <summary>
/// Byte parity with go-credential-sdk processor.Canonicalize (library) and processor.CanonicalizeDocument
/// (legacy). Every expected string was produced by running the Go SDK (json-gold v0.7.0) on the same JSON.
/// </summary>
public class CanonicalizerGoParityTests
{
    private const string NumbersJson = """
        {
          "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://www.w3.org/ns/credentials/examples/v2",
            {
              "typedInt": {"@id": "https://example.org/typedInt", "@type": "http://www.w3.org/2001/XMLSchema#integer"},
              "typedDbl": {"@id": "https://example.org/typedDbl", "@type": "http://www.w3.org/2001/XMLSchema#double"},
              "typedIntFrac": {"@id": "https://example.org/typedIntFrac", "@type": "http://www.w3.org/2001/XMLSchema#integer"}
            }
          ],
          "id": "urn:uuid:9b2f6a0e-0000-4000-8000-000000000001",
          "type": ["VerifiableCredential"],
          "issuer": "did:example:issuer",
          "credentialSubject": {
            "id": "did:example:subject",
            "half": 0.5,
            "tenth": 0.1,
            "big": 1e20,
            "bigInt": 100000000000000000000,
            "e19": 1e19,
            "e21": 1e21,
            "beyondSafe": 9007199254740993,
            "ts": 1700000000,
            "flag": true,
            "off": false,
            "answer": 42,
            "oneHalf": 1.5,
            "neg": -3,
            "one": 1.0,
            "small": 0.00001,
            "million": 1000000,
            "large": 123456789012,
            "typedInt": 7,
            "typedDbl": 7,
            "typedIntFrac": 2.5
          }
        }
        """;

    // go: processor.Canonicalize
    private const string NumbersLibrary = """
        <did:example:subject> <https://example.org/typedDbl> "7.0E0"^^<http://www.w3.org/2001/XMLSchema#double> .
        <did:example:subject> <https://example.org/typedInt> "7"^^<http://www.w3.org/2001/XMLSchema#integer> .
        <did:example:subject> <https://example.org/typedIntFrac> "2.5E0"^^<http://www.w3.org/2001/XMLSchema#integer> .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#answer> "42"^^<http://www.w3.org/2001/XMLSchema#integer> .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#beyondSafe> "9007199254740992"^^<http://www.w3.org/2001/XMLSchema#integer> .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#big> "1.0E20"^^<http://www.w3.org/2001/XMLSchema#double> .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#bigInt> "1.0E20"^^<http://www.w3.org/2001/XMLSchema#double> .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#e19> "1.0E19"^^<http://www.w3.org/2001/XMLSchema#double> .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#e21> "1.0E21"^^<http://www.w3.org/2001/XMLSchema#double> .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#flag> "true"^^<http://www.w3.org/2001/XMLSchema#boolean> .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#half> "5.0E-1"^^<http://www.w3.org/2001/XMLSchema#double> .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#large> "123456789012"^^<http://www.w3.org/2001/XMLSchema#integer> .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#million> "1000000"^^<http://www.w3.org/2001/XMLSchema#integer> .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#neg> "-3"^^<http://www.w3.org/2001/XMLSchema#integer> .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#off> "false"^^<http://www.w3.org/2001/XMLSchema#boolean> .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#one> "1"^^<http://www.w3.org/2001/XMLSchema#integer> .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#oneHalf> "1.5E0"^^<http://www.w3.org/2001/XMLSchema#double> .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#small> "1.0E-5"^^<http://www.w3.org/2001/XMLSchema#double> .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#tenth> "1.0E-1"^^<http://www.w3.org/2001/XMLSchema#double> .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#ts> "1700000000"^^<http://www.w3.org/2001/XMLSchema#integer> .
        <urn:uuid:9b2f6a0e-0000-4000-8000-000000000001> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://www.w3.org/2018/credentials#VerifiableCredential> .
        <urn:uuid:9b2f6a0e-0000-4000-8000-000000000001> <https://www.w3.org/2018/credentials#credentialSubject> <did:example:subject> .
        <urn:uuid:9b2f6a0e-0000-4000-8000-000000000001> <https://www.w3.org/2018/credentials#issuer> <did:example:issuer> .

        """;

    // go: processor.CanonicalizeDocument
    private const string NumbersLegacy = """
        <did:example:subject> <https://example.org/typedDbl> "7" .
        <did:example:subject> <https://example.org/typedInt> "7" .
        <did:example:subject> <https://example.org/typedIntFrac> "2.5" .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#answer> "42" .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#beyondSafe> "9.007199254740992e+15" .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#big> "1e+20" .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#bigInt> "1e+20" .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#e19> "1e+19" .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#e21> "1e+21" .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#flag> "true"^^<http://www.w3.org/2001/XMLSchema#boolean> .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#half> "0.5" .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#large> "1.23456789012e+11" .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#million> "1e+06" .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#neg> "-3" .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#off> "false"^^<http://www.w3.org/2001/XMLSchema#boolean> .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#one> "1" .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#oneHalf> "1.5" .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#small> "1e-05" .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#tenth> "0.1" .
        <did:example:subject> <https://www.w3.org/ns/credentials/examples#ts> "1.7e+09" .
        <urn:uuid:9b2f6a0e-0000-4000-8000-000000000001> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://www.w3.org/2018/credentials#VerifiableCredential> .
        <urn:uuid:9b2f6a0e-0000-4000-8000-000000000001> <https://www.w3.org/2018/credentials#credentialSubject> <did:example:subject> .
        <urn:uuid:9b2f6a0e-0000-4000-8000-000000000001> <https://www.w3.org/2018/credentials#issuer> <did:example:issuer> .

        """;

    private static Dictionary<string, object?> Dict(string json) =>
        JsonSerializer.Deserialize<Dictionary<string, object?>>(json)!;

    private static string Canon(Dictionary<string, object?> doc, bool legacy) =>
        Encoding.UTF8.GetString(legacy
            ? Canonicalizer.CanonicalizeDocument(doc) // Go CanonicalizeDocument, the lenient Hash() path
            : Canonicalizer.CanonicalizeWithoutProof(doc));

    [Fact]
    public void Library_Numbers_MatchGo() => Assert.Equal(NumbersLibrary, Canon(Dict(NumbersJson), false));

    [Fact]
    public void Legacy_Numbers_MatchGo() => Assert.Equal(NumbersLegacy, Canon(Dict(NumbersJson), true));

    [Fact]
    public void Numbers_IgnoreHostCulture()
    {
        var saved = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = new CultureInfo("vi-VN"); // decimal comma
            Assert.Equal(NumbersLegacy, Canon(Dict(NumbersJson), true));
            Assert.Equal(NumbersLibrary, Canon(Dict(NumbersJson), false));
        }
        finally
        {
            CultureInfo.CurrentCulture = saved;
        }
    }

    [Fact]
    public void Legacy_NativeClrNumbers_FormatLikeGoFloat64()
    {
        // A VC built in code rather than parsed from JSON: same bytes as the JSON form.
        var doc = Dict(NumbersJson);
        var subject = Dict(((JsonElement)doc["credentialSubject"]!).GetRawText());
        subject["half"] = 0.5m;
        subject["ts"] = 1700000000;
        subject["million"] = 1000000L;
        subject["flag"] = true;
        doc["credentialSubject"] = subject;
        Assert.Equal(NumbersLegacy, Canon(doc, true));
        Assert.Equal(NumbersLibrary, Canon(doc, false));
    }

    [Fact]
    public void SdJsonLd_Numbers_MatchGo()
    {
        // Newtonsoft reads 100000000000000000000 (how Go's encoding/json writes 1e20) as a BigInteger.
        var doc = JObject.Parse(NumbersJson);
        Assert.Equal(JTokenType.Integer, doc["credentialSubject"]!["bigInt"]!.Type);
        Assert.Equal(NumbersLibrary, Encoding.UTF8.GetString(SdJsonLd.Canonicalize(doc)));
        Assert.Equal(NumbersLibrary, string.Concat(SdJsonLd.CanonicalizeWithIdMap(doc).NQuads));
    }

    [Fact]
    public void NonJsonClrValues_CanonicalizeAsTheirJson()
    {
        const string json = """
            {"@context": ["https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/examples/v2"],
             "id": "urn:uuid:1", "type": ["VerifiableCredential"], "issuer": "did:example:issuer",
             "credentialSubject": {"id": "did:example:subject", "tags": ["a", "b"], "codes": ["x"], "meta": {"k": 2}}}
            """;
        var fromClr = Dict(json);
        fromClr["credentialSubject"] = new Dictionary<string, object?>
        {
            ["id"] = "did:example:subject",
            ["tags"] = new List<string> { "a", "b" },
            ["codes"] = new[] { "x" },
            ["meta"] = JObject.Parse("""{"k": 2}"""),
        };
        foreach (var legacy in new[] { false, true })
        {
            Assert.Equal(Canon(Dict(json), legacy), Canon(fromClr, legacy));
        }
        Assert.Contains("<https://www.w3.org/ns/credentials/examples#tags> \"a\" .", Canon(fromClr, true));
    }

    // ---- SafeMode (Go canonicalize_safemode_test.go) ----

    private const string UndefinedTermJson = """
        {"@context": ["https://www.w3.org/ns/credentials/v2"], "id": "urn:uuid:1",
         "type": ["VerifiableCredential"], "issuer": "did:example:issuer",
         "credentialSubject": {"id": "did:example:subject", "age": 18}}
        """;

    [Fact]
    public void Library_RejectsUndefinedTerm_LegacyDropsIt()
    {
        var e = Assert.Throws<InvalidOperationException>(() => Canon(Dict(UndefinedTermJson), false));
        Assert.Contains("absolute IRI", e.Message);

        // Go CanonicalizeDocumentLossless (legacy hex, JsonWebSignature2020) refuses it as well.
        e = Assert.Throws<InvalidOperationException>(() => Canonicalizer.CanonicalizeDocument(Dict(UndefinedTermJson), lossless: true));
        Assert.Contains("absolute IRI", e.Message);

        // Go CanonicalizeDocument output (Hash(), anchored digests): age silently dropped.
        Assert.Equal("""
            <urn:uuid:1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://www.w3.org/2018/credentials#VerifiableCredential> .
            <urn:uuid:1> <https://www.w3.org/2018/credentials#credentialSubject> <did:example:subject> .
            <urn:uuid:1> <https://www.w3.org/2018/credentials#issuer> <did:example:issuer> .

            """, Canon(Dict(UndefinedTermJson), true));
    }

    [Fact]
    public void Library_RejectsUndefinedType()
    {
        const string json = """
            {"@context": ["https://www.w3.org/ns/credentials/v2"], "id": "urn:uuid:1",
             "type": ["VerifiableCredential", "UndefinedType"], "issuer": "did:example:issuer",
             "credentialSubject": {"id": "did:example:subject"}}
            """;
        var e = Assert.Throws<InvalidOperationException>(() => Canon(Dict(json), false));
        Assert.Contains("UndefinedType", e.Message);
        e = Assert.Throws<InvalidOperationException>(() => SdJsonLd.CanonicalizeWithIdMap(SdJsonLd.ParseJson(json)));
        Assert.Contains("UndefinedType", e.Message);
        Assert.Throws<InvalidOperationException>(() => SdJsonLd.ExpandJsonLd(SdJsonLd.ParseJson(json)));
    }

    [Theory]
    [InlineData("credential-123", "did:example:issuer", "did:example:subject")]
    [InlineData("urn:uuid:1", "issuer-1", "did:example:subject")]
    [InlineData("urn:uuid:1", "did:example:issuer", "subject-1")]
    public void Library_RejectsRelativeId(string id, string issuer, string subject)
    {
        var json = $$"""
            {"@context": ["https://www.w3.org/ns/credentials/v2"], "id": "{{id}}", "type": ["VerifiableCredential"],
             "issuer": "{{issuer}}", "validUntil": "2030-01-01T00:00:00Z", "credentialSubject": {"id": "{{subject}}" } }
            """;
        var e = Assert.Throws<InvalidOperationException>(() => Canon(Dict(json), false));
        Assert.Contains("not an absolute IRI", e.Message);
        Assert.Throws<InvalidOperationException>(() => SdJsonLd.CanonicalizeWithIdMap(SdJsonLd.ParseJson(json)));
    }

    [Fact]
    public void Library_RejectsEmptyOutput()
    {
        var e = Assert.Throws<InvalidOperationException>(() =>
            Canon(Dict("""{"@context": ["https://www.w3.org/ns/credentials/v2"]}"""), false));
        Assert.Contains("no N-Quads", e.Message);
    }
}
