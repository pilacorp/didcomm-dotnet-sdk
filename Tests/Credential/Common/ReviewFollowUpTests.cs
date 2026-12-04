using System.Globalization;
using System.Text;
using Newtonsoft.Json.Linq;
using Org.BouncyCastle.Math;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using SdApi = Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.EcdsaSd;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Xunit;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common;

public class ReviewFollowUpTests
{
    [Fact]
    public void Base64UrlDecode_IsStrictLikeGoRawUrlEncoding()
    {
        Assert.Equal(new byte[] { 1, 2, 3 }, U.Base64UrlDecode("AQID"));
        Assert.Throws<FormatException>(() => U.Base64UrlDecode("WyJhIl0="));       // padding
        Assert.Throws<FormatException>(() => U.Base64UrlDecode("a+b/"));           // standard alphabet
        Assert.Throws<FormatException>(() => U.Base64UrlDecode("QR"));             // stray trailing bits ("QQ" is canonical)
        Assert.Equal(new byte[] { (byte)'A' }, U.Base64UrlDecode("QQ"));
        Assert.Throws<FormatException>(() => U.Base64UrlDecode("A"));              // impossible length
        Assert.Throws<FormatException>(() => U.Base64UrlDecode("AQ\nID"));         // line break
    }

    [Fact]
    public void Rfc3339_IsInvariantAndMatchesGo()
    {
        var saved = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = new CultureInfo("tr-TR");
            Assert.Equal(DateTimeOffset.Parse("2024-01-01T00:00:00Z", CultureInfo.InvariantCulture), Rfc3339.Parse("2024-01-01T00:00:00Z"));
        }
        finally { CultureInfo.CurrentCulture = saved; }
        Assert.Equal(Rfc3339.Parse("2024-01-01T01:00:00Z"), Rfc3339.Parse("2024-01-01T00:00:00-00:60"));
        Assert.Equal(Rfc3339.Parse("2024-01-01T01:00:00Z"), Rfc3339.Parse("2024-01-01T1:00:00Z"));
        Assert.NotEqual(default, Rfc3339.Parse("2024-01-01T00:00:00,5Z"));
        Assert.NotEqual(default, Rfc3339.Parse("2024-01-01T00:00:00+24:00"));
        foreach (var bad in new[] { "2024-01-01", "2024-01-01T00:00:00", "2024-01-01T00:00:00+25:00", "2024-01-01T24:00:00Z",
                     "2024-02-30T00:00:00Z", "2024-01-01T00:00:60Z", "2024-01-01t00:00:00Z", "2024-1-01T00:00:00Z" })
        {
            Assert.False(Rfc3339.TryParse(bad, out _), bad);
        }
    }

    private static JObject Doc() => JObject.Parse(
        "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\"],\"a\":[null,{\"x\":1,\"y\":2}],\"credentialSubject\":{\"name\":\"n\"}}");

    [Fact]
    public void Pointers_WithoutLeadingSlash_AreRefused_AndEveryPointerIsChecked()
    {
        var doc = Doc();
        var priv = new string('1', 64);
        var cfg = JObject.Parse("{\"@context\":[\"https://www.w3.org/ns/credentials/v2\"],\"type\":\"DataIntegrityProof\",\"cryptosuite\":\"ecdsa-sd-2023\"}");
        var e = Assert.Throws<InvalidOperationException>(() => SdApi.CreateBaseProof(doc, cfg, new[] { "credentialSubject" }, priv));
        Assert.Contains("must start with /", e.Message);
        // the root pointer no longer hides a bad one, in either order
        Assert.Contains("does not match", Assert.Throws<InvalidOperationException>(() => SdApi.CreateBaseProof(doc, cfg, new[] { "", "/missing" }, priv)).Message);
        Assert.Contains("does not match", Assert.Throws<InvalidOperationException>(() => SdApi.CreateBaseProof(doc, cfg, new[] { "/missing", "" }, priv)).Message);
        Assert.Contains("must start with /", Assert.Throws<InvalidOperationException>(() => SdApi.DeriveProof(doc, "u", new[] { "x/validFrom" })).Message);
    }

    [Fact]
    public void VerificationMethodResolver_RefusesPrivateHostsByDefault()
    {
        var resolver = new VerificationMethodResolver("http://127.0.0.1:9");
        var e = Assert.ThrowsAny<Exception>(() => resolver.ResolveDocument("did:example:a"));
        Assert.Contains("blocked address", e.Message + e.InnerException?.Message);
    }

    [Fact]
    public void EcdsaSigner_SignsLowS_AndJwtSignaturesAre64Bytes()
    {
        var n = Org.BouncyCastle.Asn1.Sec.SecNamedCurves.GetByName("secp256k1").N;
        for (var i = 0; i < 20; i++)
        {
            var sig = EcdsaSigner.Sign(Encoding.UTF8.GetBytes("m" + i), new string('7', 64));
            Assert.Equal(65, sig.Length);
            Assert.True(new BigInteger(1, sig[32..64]).CompareTo(n.ShiftRight(1)) <= 0, "high S");
        }
    }

    [Fact]
    public void EcdsaSdBaseSignature_AcceptsGoEthereum65ByteForm()
    {
        var priv = new string('7', 64);
        var digest = System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes("base"));
        var sig65 = EcdsaSigner.Sign(digest, priv); // R||S||V
        Assert.Equal(65, sig65.Length);
        var pub = EcdsaRawVerifier.PublicKeyFromHex(
            Convert.ToHexString(new Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters("EC",
                Org.BouncyCastle.Asn1.Sec.SecNamedCurves.GetByName("secp256k1").G.Multiply(new BigInteger(priv, 16)),
                new Org.BouncyCastle.Crypto.Parameters.ECDomainParameters(Org.BouncyCastle.Asn1.Sec.SecNamedCurves.GetByName("secp256k1"))).Q.GetEncoded(true)),
            "secp256k1");
        Assert.True(EcdsaRawVerifier.VerifySd(pub, digest, sig65));
        Assert.True(EcdsaRawVerifier.VerifySd(pub, digest, sig65[..64]));
        Assert.False(EcdsaRawVerifier.Verify(pub, digest, sig65)); // the plain verifier stays exact
        var bad = (byte[])sig65.Clone();
        bad[3] ^= 1;
        Assert.False(EcdsaRawVerifier.VerifySd(pub, digest, bad));
        Assert.False(EcdsaRawVerifier.VerifySd(pub, digest, sig65.Concat(new byte[] { 0 }).ToArray()));
    }
}
