using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Math;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.JsonMap;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.DidV2;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using Xunit;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;
using SdApi = Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd.EcdsaSd;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common;

public class ReviewDec7Tests
{
    private const string Did = "did:example:issuer";
    private static readonly string Priv = new('7', 64);

    private sealed class OneDoc : IDidDocumentResolver
    {
        private readonly DidDocument _doc;
        public OneDoc(DidDocument doc) => _doc = doc;
        public DidDocument ResolveDocument(string did) => _doc;
    }

    private static DidDocument P256Doc() => new()
    {
        Id = Did,
        VerificationMethod = new List<VerificationMethodEntry>
        {
            new() { Id = Did + "#key-1", Type = "Multikey", Controller = Did, PublicKeyMultibase = Multikey.EncodeP256(P256Signer.PublicFromPrivate(Priv)) }
        },
        AssertionMethod = new List<string> { Did + "#key-1" }
    };

    private static CredentialContents Contents(DateTime? until = null) => new()
    {
        Context = new List<object> { "https://www.w3.org/ns/credentials/v2" },
        Id = "urn:uuid:1",
        Issuer = Did,
        Types = new List<string> { "VerifiableCredential" },
        Subject = new List<Subject> { new() { Id = "did:example:subject" } },
        ValidFrom = new DateTime(2025, 1, 1, 0, 0, 0, DateTimeKind.Utc),
        ValidUntil = until ?? default
    };

    private static JwtCredential Signed(CredentialContents c)
    {
        var cred = JwtCredential.NewJwtCredential(c, CredentialOpts.WithResolver(new OneDoc(P256Doc())));
        cred.AddProof(Priv);
        return cred;
    }

    [Fact]
    public void SyncEpochAndNonce_AreReadFromTheChain()
    {
        var calls = new List<string>();
        string Rpc(string url, string body)
        {
            using var req = JsonDocument.Parse(body);
            var method = req.RootElement.GetProperty("method").GetString()!;
            calls.Add(method);
            var result = method == "eth_call" ? "0x" + new string('0', 63) + "7" : "0x5";
            return $"{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"{result}\"}}";
        }
        var pub = Convert.ToHexString(SecNamedCurves.GetByName("secp256k1").G.Multiply(new BigInteger(new string('2', 64), 16)).Normalize().GetEncoded(false));
        var signers = new DidOption[]
        {
            DidOptions.WithIssuerSigner(new DefaultDidSigner(new string('1', 64))),
            DidOptions.WithDidSigner(new DefaultDidSigner(new string('2', 64))),
            DidOptions.WithCapId("0x" + new string('a', 64))
        };
        var generator = new DidGenerator(DidOptions.WithRpcTransport(Rpc));

        var synced = generator.GenerateDidTx(1, pub, "", null,
            signers.Concat(new[] { DidOptions.WithSyncEpoch(true), DidOptions.WithSyncNonce(true) }).ToArray());
        Assert.Contains("eth_call", calls);
        Assert.Contains("eth_getTransactionCount", calls);

        calls.Clear();
        var explicitValues = generator.GenerateDidTx(1, pub, "", null,
            signers.Concat(new[] { DidOptions.WithEpoch(7), DidOptions.WithNonce(5) }).ToArray());
        Assert.Empty(calls);
        // same signed bytes: the fetched epoch and nonce are what was signed
        Assert.Equal(JsonSerializer.Serialize(explicitValues.Transaction), JsonSerializer.Serialize(synced.Transaction));
    }

    [Fact]
    public void JwtCredential_RefusesToSignTwice_UnlessReplaceProof()
    {
        var cred = Signed(Contents());
        Assert.Contains("WithReplaceProof", Assert.Throws<InvalidOperationException>(() => cred.AddProof(Priv)).Message);
        Assert.Throws<InvalidOperationException>(() => cred.AddCustomProof(new Pila.CredentialSdk.DidComm.Credential.Common.Dto.Proof { Signature = new byte[64] }));
        cred.AddProof(Priv, CredentialOpts.WithReplaceProof());
    }

    [Fact]
    public void CheckExpiration_RefusesAnExpiredCredential_AndLeewayWidensTheWindow()
    {
        var resolver = new OneDoc(P256Doc());
        var token = (string)Signed(Contents(DateTime.UtcNow.AddMinutes(-5))).Serialize();
        var parsed = JwtCredential.ParseJwtCredential(token);
        parsed.Verify(CredentialOpts.WithOffline(), CredentialOpts.WithResolver(resolver)); // not checked unless asked
        Assert.Contains("expired", Assert.Throws<InvalidOperationException>(() => parsed.Verify(
            CredentialOpts.WithOffline(), CredentialOpts.WithResolver(resolver), CredentialOpts.WithCheckExpiration())).Message);
        parsed.Verify(CredentialOpts.WithOffline(), CredentialOpts.WithResolver(resolver), CredentialOpts.WithCheckExpiration(),
            CredentialOpts.WithLeeway(TimeSpan.FromHours(1)));
        Assert.Throws<InvalidOperationException>(() => Validity.CheckPeriod("presentation",
            new Dictionary<string, object> { ["validFrom"] = "2999-01-01T00:00:00Z" }, TimeSpan.Zero));
    }

    [Fact]
    public void JwtCredentialPath_RefusesSdJwt()
    {
        var token = (string)Signed(Contents()).Serialize();
        Assert.Contains(JwtCredential.SdJwtRequiresJose, Assert.Throws<ArgumentException>(() => JwtCredential.ParseJwtCredential(token + "~")).Message);
        var parts = token.Split('.');
        var payload = U.Base64UrlEncode(Encoding.UTF8.GetBytes("{\"vc\":{\"_sd\":[\"x\"]}}"));
        Assert.Contains(JwtCredential.SdJwtRequiresJose, Assert.Throws<ArgumentException>(() => JwtCredential.ParseJwtCredential($"{parts[0]}.{payload}.{parts[2]}")).Message);
        var contents = Contents();
        contents.Subject[0].CustomFields["_sd"] = new List<object> { "digest" };
        Assert.Contains(JwtCredential.SdJwtRequiresJose, Assert.Throws<InvalidOperationException>(() => Signed(contents)).Message);
    }

    [Fact]
    public void TermsOfUse_IsSerialized_AndTypeIsRequired()
    {
        var c = Contents();
        c.TermsOfUse.Add(new TermsOfUse { Id = "urn:p:1", Type = "IssuerPolicy" });
        var json = Encoding.UTF8.GetString(Signed(c).GetContents());
        Assert.Contains("\"termsOfUse\":[{\"type\":\"IssuerPolicy\",\"id\":\"urn:p:1\"}]", json);
        c.TermsOfUse.Add(new TermsOfUse { Id = "urn:p:2" });
        Assert.Throws<ArgumentException>(() => CredentialHelper.SerializeCredentialContents(c));
    }

    [Fact]
    public void LatestVm_TieBreaksOnTheLargerId_WhateverTheOrder()
    {
        foreach (var order in new[] { new[] { "#a", "#b" }, new[] { "#b", "#a" } })
        {
            var doc = new DidDocument
            {
                Id = Did,
                VerificationMethod = order.Select(f => new VerificationMethodEntry { Id = Did + f }).ToList(),
                AssertionMethod = order.Select(f => Did + f).ToList()
            };
            Assert.Equal(Did + "#b", ResolveSigningVm.SelectLatestActiveVmForPurpose(doc, "assertionMethod").Id);
        }
    }

    [Fact]
    public void P256Signatures_AreLowS()
    {
        var half = SecNamedCurves.GetByName("secp256r1").N.ShiftRight(1);
        for (var i = 0; i < 24; i++)
        {
            var digest = System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes("m" + i));
            Assert.True(new BigInteger(1, P256Signer.Sign(digest, Priv), 32, 32).CompareTo(half) <= 0);
        }
    }

    [Theory]
    [InlineData("http://[::ffff:10.0.0.1]/x")]
    [InlineData("http://198.18.0.1/x")]
    [InlineData("http://192.0.2.1/x")]
    [InlineData("http://240.0.0.1/x")]
    public void ResolverGuard_RefusesNonPublicForms(string url)
    {
        Assert.ThrowsAny<Exception>(() => ResolverGuard.ValidateUrl(url, false));
    }

    [Fact]
    public void JsonMap_VerifiesAnEcdsaSdProof()
    {
        var map = new JsonMap
        {
            ["@context"] = new List<object> { "https://www.w3.org/ns/credentials/v2" },
            ["type"] = new List<object> { "VerifiableCredential" },
            ["issuer"] = Did,
            ["credentialSubject"] = new Dictionary<string, object> { ["id"] = "did:example:subject" }
        };
        var config = new Dictionary<string, object>
        {
            ["type"] = "DataIntegrityProof", ["cryptosuite"] = "ecdsa-sd-2023", ["created"] = "2025-01-01T00:00:00Z",
            ["verificationMethod"] = Did + "#key-1", ["proofPurpose"] = "assertionMethod"
        };
        var docJ = Newtonsoft.Json.Linq.JObject.FromObject(map);
        var cfgJ = Newtonsoft.Json.Linq.JObject.FromObject(config);
        cfgJ["@context"] = docJ["@context"]!.DeepClone();
        var proofValue = SdApi.CreateBaseProof(docJ, cfgJ, new[] { "/issuer" }, Priv);
        map["proof"] = new Dictionary<string, object>(config) { ["proofValue"] = proofValue };
        Assert.True(map.VerifyProof(new OneDoc(P256Doc())));
        map["issuer"] = "did:example:other";
        Assert.ThrowsAny<Exception>(() => map.VerifyProof(new OneDoc(P256Doc())));
    }
}
