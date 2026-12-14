using System.Text;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Jwt;
using Pila.CredentialSdk.DidComm.Credential.Common.Signers;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Tests.Credential.Common.Signers;
using Xunit;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Jwt;

public class JwtParityTests
{
    private const string Did = "did:nda:testnet:0xGoIssuer";

    private static StaticDidResolver GoResolver() => new(DidDocument.Parse(SdJwtParityTests.Fixture("didDoc").GetRawText()));

    private static string Token(object header, object body, ISignerProvider signer)
    {
        var input = U.Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(header)) + "." +
                    U.Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(body));
        return input + "." + JwtSigner.SignString(input, signer);
    }

    private static Dictionary<string, object?> Header(string kid = "key-1", string alg = "ES256K", string typ = "vc+jwt") =>
        new() { ["alg"] = alg, ["kid"] = Did + "#" + kid, ["typ"] = typ };

    private static Dictionary<string, object?> Body(params (string, object?)[] extra)
    {
        var b = new Dictionary<string, object?> { ["issuer"] = Did };
        foreach (var (k, v) in extra) b[k] = v;
        return b;
    }

    private static DefaultProvider Secp() => new(SignerProviderTests.SecpKey);

    private static void Rejects(string token, string message, IDidDocumentResolver? resolver = null) =>
        Assert.Contains(message,
            Assert.Throws<InvalidOperationException>(() => JwtVerifier.Verify(token, resolver ?? GoResolver())).Message);

    // Tokens signed and accepted by Go against the Go-built document.
    [Theory]
    [InlineData("key-1")] // publicKeyHex
    [InlineData("key-2")] // P-256 JWK
    [InlineData("key-3")] // P-256 Multikey
    public void Verify_GoTokens(string kid) =>
        JwtVerifier.Verify(SdJwtParityTests.Fixture("tokens").GetProperty(kid).GetString()!, GoResolver());

    [Fact]
    public void SigningKey_Resolve_ThenSameTokenBytesAsGo()
    {
        var go = SdJwtParityTests.Fixture("tokens").GetProperty("key-1").GetString()!;
        var parts = go.Split('.');
        var key = SigningKey.Resolve(Did, "assertionMethod", "key-1", GoResolver());
        Assert.Equal("ES256K", key.Alg);
        var input = parts[0] + "." + parts[1];
        var digest = System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(input));
        Assert.Equal(parts[2], key.Accept(input, Secp().Sign(digest)));
        Assert.Equal("ES256", SigningKey.Resolve(Did, "assertionMethod", "#key-3", GoResolver()).Alg);
        Assert.Throws<InvalidOperationException>(() => SigningKey.Resolve(Did, "assertionMethod", "key-4", GoResolver()));
        Assert.Equal("ES256K", JwtVerifier.AlgForKeyKind(VerificationMethodKeyKind.Secp256k1));
        Assert.Throws<InvalidOperationException>(() => JwtVerifier.AlgForKeyKind(VerificationMethodKeyKind.Rsa));
    }

    [Fact]
    public void Verify_HeaderRules()
    {
        var good = Token(Header(), Body(), Secp());
        JwtVerifier.Verify(good, GoResolver());
        Rejects(good + ".x", "invalid JWT format");
        Rejects("\"" + good + "\"", "invalid header");
        Rejects("!!!." + good.Split('.', 2)[1], "invalid header");
        foreach (var alg in new[] { "none", "HS256", "RS256", "" }) Rejects(Token(Header(alg: alg), Body(), Secp()), "unsupported algorithm");
        Rejects(Token(new { alg = "ES256K", typ = "vc+jwt" }, Body(), Secp()), "kid not found");
        Rejects(Token(new { alg = "ES256K", typ = "vc+jwt", kid = "#key-1" }, Body(), Secp()), "not found");
        Rejects(Token(new { alg = "ES256K", typ = "vc+jwt", kid = "key-1" }, Body(), Secp()), "not found");
        Rejects(Token(Header(alg: "ES256"), Body(), Secp()), "does not match verification method");
        Rejects(Token(Header("key-4"), Body(), Secp()), "not supported for JWT");
        Rejects(good, "unknown did", new StaticDidResolver());
        Assert.Throws<InvalidOperationException>(() => JwtVerifier.Verify(good, null!));
        Rejects(good[..^4], "signature");
        // exp and nbf are not this verifier's job
        JwtVerifier.Verify(Token(Header(), Body(("exp", 1), ("nbf", 9999999999L)), Secp()), GoResolver());
    }

    [Theory]
    [InlineData("Issuer")]
    [InlineData("ISSUER")]
    [InlineData("iſſuer")] // long s folds to s in Go's EqualFold
    public void Verify_CaseVariantSignerKey_Rejected(string key)
    {
        Rejects(Token(Header(), Body((key, "did:ex:victim")), Secp()), "only by case");
        Rejects(Token(Header(), new { iss = Did, vc = new Dictionary<string, object> { [key] = "did:ex:victim" } }, Secp()),
            "only by case");
    }

    [Fact]
    public void Verify_RevocationAndPurpose()
    {
        const string revokedAt = "2024-01-01T00:00:00Z"; // 1704067200
        IDidDocumentResolver With(string? reason, bool granted = true)
        {
            var doc = DidDocument.Parse(SdJwtParityTests.Fixture("didDoc").GetRawText());
            doc.VerificationMethod[0].Revoked = revokedAt;
            doc.VerificationMethod[0].RevocationReason = reason;
            if (!granted) doc.AssertionMethod = ["#key-2"];
            return new StaticDidResolver(doc);
        }
        string At(object? iat) => Token(Header(), iat == null ? Body() : Body(("iat", iat)), Secp());

        JwtVerifier.Verify(At(1704067199), With(RevocationReasons.Superseded));
        Rejects(At(1704067200), "revoked", With(RevocationReasons.Superseded));
        Rejects(At(99999999999999L), "revoked", With(null));
        Rejects(At(null), "missing iat", With(null));
        Rejects(At(1), "hard reason", With(RevocationReasons.KeyCompromise));
        Rejects(At(1), "not granted purpose", With(null, granted: false));
        Rejects(At("1"), "invalid iat", GoResolver());
        Rejects(At(0), "invalid iat", GoResolver());
        JwtVerifier.Verify(At(99999999999999L), GoResolver()); // far future iat: Go takes it
    }

    // A document granting only assertionMethod shows which purpose the verifier picked.
    [Theory]
    [InlineData("vc+jwt", "{}", "assertionMethod")]
    [InlineData("application/vc+jwt", "{}", "assertionMethod")]
    [InlineData("vc+sd-jwt", "{}", "assertionMethod")]
    [InlineData("application/vc+sd-jwt", "{}", "assertionMethod")]
    [InlineData("vp+jwt", "{}", "authentication")]
    [InlineData("application/vp+jwt", "{}", "authentication")]
    [InlineData("JWT", "{\"vc\":{}}", "assertionMethod")]
    [InlineData("JWT", "{\"vp\":{}}", "authentication")]
    [InlineData("JWT", "{\"type\":\"VerifiableCredential\"}", "assertionMethod")]
    [InlineData("JWT", "{\"type\":[\"X\",\"VerifiablePresentation\"]}", "authentication")]
    [InlineData("JWT", "{}", "cannot determine proofPurpose")]
    [InlineData("vc+jwt", "{\"vp\":{}}", "implies proofPurpose")]
    [InlineData("vc+sd-jwt", "{\"type\":\"VerifiablePresentation\"}", "implies proofPurpose")]
    [InlineData("vp+jwt", "{\"vc\":{}}", "implies proofPurpose")]
    [InlineData("JWT", "{\"vc\":{},\"vp\":{}}", "ambiguous")]
    [InlineData("JWT", "{\"type\":[\"VerifiablePresentation\",\"VerifiableCredential\"]}", "ambiguous")]
    public void Verify_ProofPurpose(string typ, string payload, string want)
    {
        var body = JsonSerializer.Deserialize<Dictionary<string, object?>>(payload)!;
        body["iss"] = Did;
        var doc = DidDocument.Parse(SdJwtParityTests.Fixture("didDoc").GetRawText());
        doc.Authentication = [];
        var token = Token(Header(typ: typ), body, Secp());
        if (want == "assertionMethod") JwtVerifier.Verify(token, new StaticDidResolver(doc));
        else Rejects(token, want == "authentication" ? "not granted purpose 'authentication'" : want, new StaticDidResolver(doc));
    }

    [Theory]
    // accepted: the signer is read from iss, issuer/holder or the nested document
    [InlineData("vc+jwt", "{\"iss\":\"D\"}", null)]
    [InlineData("vc+jwt", "{\"issuer\":\"D\"}", null)]
    [InlineData("vc+jwt", "{\"issuer\":{\"id\":\"D\"},\"iss\":\"D\"}", null)]
    [InlineData("vp+jwt", "{\"holder\":\"D\"}", null)]
    [InlineData("vp+jwt", "{\"holder\":{\"id\":\"D\"}}", null)]
    [InlineData("JWT", "{\"iss\":\"D\",\"vc\":{\"issuer\":\"D\"}}", null)]
    // rejected
    [InlineData("vc+jwt", "{\"iss\":\"D\",\"issuer\":\"did:v\"}", "does not match")]
    [InlineData("vc+jwt", "{\"iss\":\"D\",\"issuer\":{\"id\":\"did:v\"}}", "does not match")]
    [InlineData("vp+jwt", "{\"iss\":\"D\",\"holder\":\"did:v\"}", "does not match")]
    [InlineData("JWT", "{\"iss\":\"D\",\"vc\":{\"issuer\":\"did:v\"}}", "does not match")]
    [InlineData("vp+jwt", "{\"issuer\":\"D\"}", "names no signer")]
    [InlineData("vc+jwt", "{\"holder\":\"D\"}", "names no signer")]
    [InlineData("vc+jwt", "{}", "names no signer")]
    [InlineData("vc+jwt", "{\"iss\":\"D\",\"issuer\":[\"D\"]}", "must be a string or an object")]
    [InlineData("vc+jwt", "{\"iss\":\"D\",\"issuer\":{}}", "must be a string or an object")]
    [InlineData("vc+jwt", "{\"iss\":\"D\",\"issuer\":{\"id\":1}}", "must be a string or an object")]
    [InlineData("JWT", "{\"iss\":\"D\",\"vp\":{\"holder\":null}}", "must be a string or an object")]
    [InlineData("vp+jwt", "{\"iss\":\"D\",\"HOLDER\":\"did:v\"}", "only by case")]
    [InlineData("vp+jwt", "{\"iss\":\"D\",\"Holder\":\"did:v\"}", "only by case")]
    public void Verify_Signer(string typ, string payload, string? error)
    {
        var token = Token(Header(typ: typ), JsonSerializer.Deserialize<JsonElement>(payload.Replace("\"D\"", "\"" + Did + "\"")), Secp());
        if (error == null) JwtVerifier.Verify(token, GoResolver());
        else Rejects(token, error);
    }

    [Fact]
    public void Verify_HighSAccepted_OtherLengthsRejected()
    {
        var token = Token(Header(), Body(), Secp());
        var parts = token.Split('.');
        var sig = U.Base64UrlDecode(parts[2]);
        var n = VerificationMethodMaterial.Domain("secp256k1").N;
        var high = n.Subtract(new Org.BouncyCastle.Math.BigInteger(1, sig, 32, 32)).ToByteArrayUnsigned();
        byte[] highSig = [.. sig[..32], .. new byte[32 - high.Length], .. high];
        JwtVerifier.Verify($"{parts[0]}.{parts[1]}.{U.Base64UrlEncode(highSig)}", GoResolver());
        foreach (var bad in new[] { sig[..63], [.. sig, 0], Array.Empty<byte>() })
        {
            Rejects($"{parts[0]}.{parts[1]}.{U.Base64UrlEncode(bad)}", "signature length");
        }
    }

    [Fact]
    public void CheckTimeClaims()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1000);
        void Check(object claims, int leeway = 0) =>
            JwtClaims.CheckTimeClaims(JsonSerializer.SerializeToElement(claims), TimeSpan.FromSeconds(leeway), now);

        Check(new { });
        Check(new { exp = 1001, nbf = 1000 });
        Assert.Throws<InvalidOperationException>(() => Check(new { exp = 1000 }));          // boundary exclusive
        Check(new { exp = 1000 }, leeway: 1);
        Assert.Throws<InvalidOperationException>(() => Check(new { exp = 999 }, leeway: 1)); // now - leeway == exp
        Assert.Throws<InvalidOperationException>(() => Check(new { nbf = 1001 }));
        Check(new { nbf = 1001 }, leeway: 1);
        foreach (var name in new[] { "iat", "nbf", "exp" })
        {
            foreach (var bad in new object[] { 0, -5, 0.5, "1", true })
            {
                var payload = JsonSerializer.SerializeToElement(new Dictionary<string, object> { [name] = bad });
                Assert.Throws<InvalidOperationException>(() => JwtClaims.NumericClaim(payload, name));
            }
        }
        Assert.Null(JwtClaims.NumericClaim(JsonSerializer.SerializeToElement(new { iat = (int?)null }), "iat"));
    }
}
