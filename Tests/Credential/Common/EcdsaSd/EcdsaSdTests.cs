using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Newtonsoft.Json.Linq;
using Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd;
using Pila.CredentialSdk.DidComm.Credential.Common.JsonMap;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Xunit;
using Sd = Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.EcdsaSd;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.EcdsaSd;

/// <summary>
/// ECDSA-SD (ecdsa-sd-2023) conformance against the W3C vc-di-ecdsa worked
/// example (vectors/ copied from the Java SDK, authored by W3C/digitalbazaar —
/// see vectors/SOURCE.md). Each byte-exact assertion reproduces a published
/// value; a green run means the .NET implementation matches the W3C example.
/// </summary>
public class EcdsaSdTests
{
    private static readonly string VectorsDir =
        Path.Combine(AppContext.BaseDirectory, "Credential", "Common", "EcdsaSd", "vectors");

    // DateParseHandling.None: the public ecdsa-sd entry points refuse a JObject whose dates Newtonsoft already rewrote.
    private static JObject Parse(string json) => (JObject)SdJsonLd.ParseJson(json);
    private static string Read(string name) => File.ReadAllText(Path.Combine(VectorsDir, name));
    private static JObject Cred() => Parse(Read("credential.json"));
    private static JObject Expected() => Parse(Read("expected.json"));
    private static JObject Keys() => Parse(Read("keys.json"));
    private static JObject Pointers() => Parse(Read("pointers.json"));

    private static string[] MandatoryPointers() =>
        Pointers()["mandatoryPointers"]!.Select(t => t.Value<string>()!).ToArray();

    private static string[] SelectivePointers() =>
        Pointers()["selectivePointers"]!.Select(t => t.Value<string>()!).ToArray();

    private static JObject ProofConfig(JObject exp, JToken? context)
    {
        var pc = (JObject)exp["proofConfig"]!.DeepClone();
        pc["@context"] = context?.DeepClone();
        return pc;
    }

    private static string IssuerPrivHex() =>
        global::Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.EcdsaSd
            .DecodeP256PrivMultibaseToHex(Keys()["baseKeyPair"]!["secretKeyMultibase"]!.Value<string>()!);

    private static Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters IssuerPub() =>
        global::Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.EcdsaSd
            .P256PubFromMultibase(Keys()["baseKeyPair"]!["publicKeyMultibase"]!.Value<string>()!);

    // ---- Phase 0: canonicalize with id map (Example 75) + HMAC labels (Example 76)

    [Fact]
    public void CanonicalizeWithIdMap_MatchesW3CCanonicalNQuads()
    {
        var (nquads, idMap) = SdJsonLd.CanonicalizeWithIdMap(Cred());
        Assert.Equal(Read("canonical.nq"), string.Concat(nquads));

        var hmacKey = Convert.FromHexString(Keys()["hmacKeyString"]!.Value<string>()!);
        var expLabels = (JObject)Expected()["hmacLabels"]!;
        var seen = new HashSet<string>();
        foreach (var c14n in idMap.Values)
        {
            if (!seen.Add(c14n))
            {
                continue;
            }
            using var mac = new HMACSHA256(hmacKey);
            var tag = mac.ComputeHash(Encoding.UTF8.GetBytes(c14n));
            var hmacLabel = "u" + Convert.ToBase64String(tag).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            Assert.Equal(expLabels[c14n]!.Value<string>(), hmacLabel);
        }
        Assert.Equal(expLabels.Count, seen.Count);
    }

    // ---- Phase 2: selective-disclosure document (Example 85), via DeriveProof

    [Fact]
    public void DeriveProof_RevealDoc_MatchesW3CRevealJson()
    {
        var exp = Expected();
        var (revealDoc, _) = global::Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.EcdsaSd
            .DeriveProof(Cred(), exp["baseProofValue"]!.Value<string>()!, SelectivePointers());

        var want = Parse(Read("reveal.json"));
        Assert.True(JToken.DeepEquals(want, revealDoc),
            $"reveal doc mismatch:\n--- got ---\n{revealDoc}\n--- want ---\n{want}");
    }

    // ---- Phase 6: base proof value round-trip byte-exact, via byte-exact issuance.
    // CreateBaseProofDeterministic uses RFC 6979 (raw S) + the fixed hmac/ephemeral
    // keys to reproduce Example 82 exactly. This validates canonicalize, grouping,
    // proofHash, mandatoryHash, label map, skolemization and CBOR serialization.

    [Fact]
    public void CreateBaseProofDeterministic_ReproducesW3CBaseProofValue()
    {
        var exp = Expected();
        var keys = Keys();
        var hmacKey = Convert.FromHexString(keys["hmacKeyString"]!.Value<string>()!);
        var ephPriv = global::Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.EcdsaSd
            .DecodeP256PrivMultibaseToHex(keys["proofKeyPair"]!["secretKeyMultibase"]!.Value<string>()!);
        var issuerPriv = IssuerPrivHex();

        var got = global::Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.EcdsaSd
            .CreateBaseProofDeterministic(Cred(), ProofConfig(exp, Cred()["@context"]), MandatoryPointers(),
                hmacKey, ephPriv, issuerPriv);

        Assert.Equal(exp["baseProofValue"]!.Value<string>(), got);
    }

    // ---- Phase 6: parsing the published base proofValue and writing it again gives the same bytes (Go Phase6).

    [Fact]
    public void BaseProofValue_ParsesAndReserializesToTheSameBytes()
    {
        var value = Expected()["baseProofValue"]!.Value<string>()!;
        const System.Reflection.BindingFlags any = System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static;
        var parsed = typeof(Sd).GetMethod("ParseBaseProofValue", any)!.Invoke(null, [value])!;
        object Field(string name) => parsed.GetType().GetField(name)!.GetValue(parsed)!;
        var again = typeof(Sd).GetMethod("SerializeBaseProofValue", any)!.Invoke(null,
            [Field("BaseSignature"), Field("PublicKey"), Field("HMACKey"), Field("Signatures"), Field("MandatoryPointers")]);
        Assert.Equal(value, again);
        Assert.StartsWith("u2V0A", value); // header d9 5d 00
    }

    // ---- Phase 7: derived proof value byte-exact (Appendix B)

    [Fact]
    public void DeriveProof_ReproducesW3CDerivedProofValue()
    {
        var exp = Expected();
        var (_, derivedPv) = global::Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.EcdsaSd
            .DeriveProof(Cred(), exp["baseProofValue"]!.Value<string>()!, SelectivePointers());

        Assert.Equal(exp["derived"]!["derivedProofValue"]!.Value<string>(), derivedPv);
    }

    // ---- Verify the W3C base proof against the issuer key.

    [Fact]
    public void VerifyProof_W3CBaseProof_Succeeds()
    {
        var exp = Expected();
        global::Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.EcdsaSd
            .VerifyProof(Cred(), ProofConfig(exp, Cred()["@context"]), exp["baseProofValue"]!.Value<string>()!, IssuerPub());
    }

    // ---- Phase 8: verify the derived proof on the revealed document (W3C round trip).

    [Fact]
    public void VerifyProof_W3CDerivedProof_Succeeds()
    {
        var exp = Expected();
        var (revealDoc, derivedPv) = global::Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.EcdsaSd
            .DeriveProof(Cred(), exp["baseProofValue"]!.Value<string>()!, SelectivePointers());

        global::Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.EcdsaSd
            .VerifyProof(revealDoc, ProofConfig(exp, revealDoc["@context"]), derivedPv, IssuerPub());
    }

    // ---- Full round trip with fresh randomness: create base -> derive -> verify.

    [Fact]
    public void RoundTrip_CreateBase_Derive_Verify_Succeeds()
    {
        var exp = Expected();
        var proofConfig = ProofConfig(exp, Cred()["@context"]);

        var baseProof = global::Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.EcdsaSd
            .CreateBaseProof(Cred(), proofConfig, MandatoryPointers(), IssuerPrivHex());

        // Base proof verifies over the full document.
        global::Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.EcdsaSd
            .VerifyProof(Cred(), proofConfig, baseProof, IssuerPub());

        var (revealDoc, derivedPv) = global::Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.EcdsaSd
            .DeriveProof(Cred(), baseProof, SelectivePointers());

        global::Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.EcdsaSd
            .VerifyProof(revealDoc, ProofConfig(exp, revealDoc["@context"]), derivedPv, IssuerPub());
    }

    // ---- Tamper negative: an altered revealed claim must fail verification.

    [Fact]
    public void VerifyProof_TamperedRevealedClaim_Fails()
    {
        var exp = Expected();
        var (revealDoc, derivedPv) = global::Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.EcdsaSd
            .DeriveProof(Cred(), exp["baseProofValue"]!.Value<string>()!, SelectivePointers());

        ((JObject)revealDoc["credentialSubject"]!)["birthCountry"] = "Canada"; // was "Bahamas"

        Assert.ThrowsAny<Exception>(() =>
            global::Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.EcdsaSd
                .VerifyProof(revealDoc, ProofConfig(exp, revealDoc["@context"]), derivedPv, IssuerPub()));
    }

    // ---- Tamper negative: dropping a mandatory statement must fail verification.

    [Fact]
    public void VerifyProof_DroppedMandatoryStatement_Fails()
    {
        var exp = Expected();
        var (revealDoc, derivedPv) = global::Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.EcdsaSd
            .DeriveProof(Cred(), exp["baseProofValue"]!.Value<string>()!, SelectivePointers());

        // /issuer is mandatory; removing it drops mandatory statements.
        revealDoc.Remove("issuer");

        Assert.ThrowsAny<Exception>(() =>
            global::Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.EcdsaSd
                .VerifyProof(revealDoc, ProofConfig(exp, revealDoc["@context"]), derivedPv, IssuerPub()));
    }

    // ---- Port of Go #190 (6e9fde1) pointer_test.go.

    private static string? ErrorOf(Action a) => Record.Exception(a)?.Message;

    // #183: a pointer without a leading "/" was read as the root pointer "" (RFC 6901 §3).
    [Fact]
    public void CheckPointers_RefusesAPointerWithoutLeadingSlash()
    {
        foreach (var pointer in new[] { "credentialSubject", "credentialSubject/sailNumber", "x/validFrom" })
            Assert.Contains("must start with /", ErrorOf(() => Sd.CheckPointers(Cred(), new[] { "/issuer", pointer })) ?? "", StringComparison.Ordinal);
    }

    // VC-DI-ECDSA §3.4.12: a pointer that matches nothing is an error, whatever its place next to the root pointer.
    [Fact]
    public void CheckPointers_RefusesAPointerThatDoesNotMatch()
    {
        var document = new JObject { ["name"] = "Alice" };
        foreach (var pointers in new[] { new[] { "", "/missing" }, new[] { "/missing", "" } })
            Assert.Contains("does not match", ErrorOf(() => Sd.CheckPointers(document, pointers)) ?? "", StringComparison.Ordinal);
        Sd.CheckPointers(document, new[] { "", "/name" });
    }

    [Fact]
    public void Proofs_RefuseAPointerWithoutLeadingSlash()
    {
        var exp = Expected();
        Assert.Contains("must start with /",
            ErrorOf(() => Sd.DeriveProof(Cred(), exp["baseProofValue"]!.Value<string>()!, new[] { "credentialSubject" })) ?? "", StringComparison.Ordinal);
        Assert.Contains("must start with /",
            ErrorOf(() => Sd.CreateBaseProof(Cred(), ProofConfig(exp, Cred()["@context"]), new[] { "credentialSubject" }, IssuerPrivHex())) ?? "", StringComparison.Ordinal);
    }

    [Fact]
    public void Proofs_RefuseAPointerThatDoesNotMatch()
    {
        var exp = Expected();
        var proofConfig = ProofConfig(exp, Cred()["@context"]);
        Assert.Contains("does not match",
            ErrorOf(() => Sd.CreateBaseProof(Cred(), proofConfig, new[] { "", "/missing" }, IssuerPrivHex())) ?? "", StringComparison.Ordinal);

        var basePv = Sd.CreateBaseProof(Cred(), proofConfig, new[] { "" }, IssuerPrivHex());
        Assert.Contains("does not match",
            ErrorOf(() => Sd.DeriveProof(Cred(), basePv, new[] { "/missing" })) ?? "", StringComparison.Ordinal);
    }

    // Go's base proof keeps `make([][]byte, n)`: with every statement mandatory the signature list is `[]` (0x80), not
    // null. Its derived proof's nil slice is null (0xf6). Both readers accept either.
    [Fact]
    public void BaseProofWithEveryStatementMandatory_WritesAnEmptyArrayForSignatures()
    {
        var proofConfig = ProofConfig(Expected(), Cred()["@context"]);
        var pv = Sd.CreateBaseProof(Cred(), proofConfig, new[] { "" }, IssuerPrivHex());
        var cbor = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util.Base64UrlDecode(pv[1..])[3..];
        var reader = new System.Formats.Cbor.CborReader(cbor, System.Formats.Cbor.CborConformanceMode.Lax);
        Assert.Equal(5, reader.ReadStartArray());
        for (var i = 0; i < 3; i++) reader.ReadByteString();
        Assert.Equal(System.Formats.Cbor.CborReaderState.StartArray, reader.PeekState());
        Assert.Equal(0, reader.ReadStartArray());
    }

    // Stored mandatory pointers are read as they were issued, so older base proofs still verify and derive.
    [Fact]
    public void BaseProofsWithUncheckedMandatoryPointers_StillVerifyAndDerive()
    {
        var exp = Expected();
        foreach (var mandatory in new[] { new[] { "credentialSubject" }, new[] { "x/validFrom" }, new[] { "", "/missing" } })
        {
            var basePv = Sd.CreateBaseProofUnchecked(Cred(), ProofConfig(exp, Cred()["@context"]), mandatory, IssuerPrivHex());
            Sd.VerifyProof(Cred(), ProofConfig(exp, Cred()["@context"]), basePv, IssuerPub());
            var (revealDoc, derivedPv) = Sd.DeriveProof(Cred(), basePv, new[] { "/issuer" });
            Sd.VerifyProof(revealDoc, ProofConfig(exp, revealDoc["@context"]), derivedPv, IssuerPub());
        }
    }

    // Densifying removes the holes the selection leaves in an array. A null the document holds is data and stays.
    [Fact]
    public void SelectJsonLd_KeepsNullArrayItems()
    {
        var document = Parse("{\"list\":[\"a\",null,\"b\"]}");
        foreach (var (pointer, want) in new[] { ("/list", "[\"a\",null,\"b\"]"), ("/list/1", "[null]"), ("/list/2", "[\"b\"]") })
            Assert.Equal(want, Sd.SelectJsonLd(document, new[] { pointer })!["list"]!.ToString(Newtonsoft.Json.Formatting.None));
    }

    // A later pointer can fill a hole an earlier one left.
    [Fact]
    public void SelectJsonLd_FillsAHoleALaterPointerReaches()
    {
        var document = Parse("{\"a\":[{\"y\":\"Y0\",\"secret\":\"s0\"},{\"x\":\"X1\",\"secret\":\"s1\"}]}");
        foreach (var pointers in new[] { new[] { "/a/0/y", "/a/1/x" }, new[] { "/a/1/x", "/a/0/y" } })
            Assert.Equal("[{\"y\":\"Y0\"},{\"x\":\"X1\"}]", Sd.SelectJsonLd(document, pointers)!["a"]!.ToString(Newtonsoft.Json.Formatting.None));
    }

    // A pointer can come from a base proof, so an error quotes only its start.
    [Fact]
    public void PointerErrors_QuoteOnlyTheStartOfAPointer()
    {
        var longPart = new string('a', 1 << 20);
        var document = new JObject { ["a"] = new JObject() };
        foreach (var check in new Action[]
        {
            () => Sd.CheckPointers(document, new[] { longPart }),
            () => Sd.CheckPointers(document, new[] { "", "/" + longPart }),
            () => Sd.SelectJsonLd(document, new[] { "/" + longPart }),
            () => Sd.SelectJsonLd(document, new[] { "/a", "/a/" + longPart }),
        })
        {
            var message = ErrorOf(check);
            Assert.NotNull(message);
            Assert.True(message!.Length <= 1024, $"{message.Length} bytes");
        }
    }

    // ---- Phase 8: verify base & derived proofs through the credential path (JsonMap.VerifyProof),
    // wiring ecdsa-sd-2023 end-to-end (was NotSupportedException). Uses the W3C issuer key in a
    // resolved DID document; checked at the JsonMap layer so the issuer<->signer binding (a
    // VC-layer policy) does not reject the W3C vector whose issuer != the did:key signer.

    private static IDidDocumentResolver W3CIssuerResolver()
    {
        var vm = Expected()["proofConfig"]!["verificationMethod"]!.Value<string>()!;
        var did = vm[..vm.IndexOf('#')];
        var doc = new DidDocument
        {
            Id = did,
            VerificationMethod = new List<VerificationMethodEntry>
            {
                new()
                {
                    Id = vm, Type = "Multikey", Controller = did,
                    PublicKeyMultibase = Keys()["baseKeyPair"]!["publicKeyMultibase"]!.Value<string>()!
                }
            },
            AssertionMethod = new List<string> { vm }
        };
        return new MemoryDidDocumentResolver(doc);
    }

    private static JsonMap MapWith(JObject document, string proofValue)
    {
        // Parse with DateParseHandling.None so `created` stays a raw ISO string (Newtonsoft's
        // default would coerce it to a DateTime and re-render it in a non-ISO form).
        var exp = (JObject)Newtonsoft.Json.JsonConvert.DeserializeObject<JObject>(Read("expected.json"),
            new Newtonsoft.Json.JsonSerializerSettings { DateParseHandling = Newtonsoft.Json.DateParseHandling.None })!;
        var pc = exp["proofConfig"]!;
        var full = (JObject)document.DeepClone();
        full["proof"] = new JObject
        {
            ["type"] = "DataIntegrityProof",
            ["cryptosuite"] = "ecdsa-sd-2023",
            ["created"] = pc["created"]!.Value<string>(),
            ["verificationMethod"] = pc["verificationMethod"]!.Value<string>(),
            ["proofPurpose"] = "assertionMethod",
            ["proofValue"] = proofValue
        };
        return JsonSerializer.Deserialize<JsonMap>(full.ToString(Newtonsoft.Json.Formatting.None))!;
    }

    [Fact]
    public void VerifyProof_BaseProof_ThroughJsonMap()
    {
        var map = MapWith(Cred(), Expected()["baseProofValue"]!.Value<string>()!);
        Assert.True(map.VerifyProof(W3CIssuerResolver()));
    }

    [Fact]
    public void VerifyProof_DerivedProof_ThroughJsonMap()
    {
        var reveal = Parse(Read("reveal.json"));
        var derivedPv = Expected()["derived"]!["derivedProofValue"]!.Value<string>()!;
        var map = MapWith(reveal, derivedPv);
        Assert.True(map.VerifyProof(W3CIssuerResolver()));
    }

    // DI-1c: JSON Pointer selection rules (parity doc §"JSON Pointer selection", line 344).
    // An integer piece is an array index only, never an object key; `01` and `+1` are index 1;
    // Go uses strconv.Atoi, so a whitespace-wrapped token (" 1") is a KEY, not an index.
    private static readonly JObject PointerDoc = new()
    {
        ["arr"] = new JArray("a", "b", "c"),
        ["obj"] = new JObject { ["0"] = "x", [" 1"] = "y" },
    };

    [Theory]
    [InlineData("/arr/1", true)]    // plain index
    [InlineData("/arr/01", true)]   // leading zero accepted as 1
    [InlineData("/arr/+1", true)]   // leading plus accepted as 1
    [InlineData("/arr/0", true)]
    [InlineData("/obj/0", false)]   // integer piece never matches object key "0"
    [InlineData("/arr/ 1", false)]  // whitespace token is a key; array has no such key
    [InlineData("/obj/ 1", true)]   // whitespace token IS a valid object key here
    [InlineData("/arr/3", false)]   // out of range
    public void JsonPointer_SelectionRules(string pointer, bool matches)
    {
        var check = Record.Exception(() => Sd.CheckPointers(PointerDoc, new[] { pointer }));
        if (matches) Assert.Null(check);
        else Assert.IsType<System.InvalidOperationException>(check);
    }

    [Fact]
    public void VerifyProof_DerivedProof_TamperedRevealDoc_Fails()
    {
        var reveal = Parse(Read("reveal.json"));
        // Flip a revealed, non-mandatory statement: the ephemeral-key signature must no longer match.
        reveal["credentialSubject"]!["name"] = "Tampered Name";
        var derivedPv = Expected()["derived"]!["derivedProofValue"]!.Value<string>()!;
        var map = MapWith(reveal, derivedPv);
        Assert.ThrowsAny<System.Exception>(() => map.VerifyProof(W3CIssuerResolver()));
    }
}
