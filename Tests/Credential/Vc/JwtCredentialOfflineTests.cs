using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Math;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.Signers;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Vc;

/// <summary>
/// Drives the public JwtCredential.Verify path with an injected resolver and the
/// explicit offline mode (follow-up #1), proving verification never needs HTTP.
/// </summary>
public class JwtCredentialOfflineTests
{
    private const string Priv = "11112222333344445555666677778888999900001111222233334444555566aa";
    private const string Did = "did:nda:testnet:0xOFFLINE";

    private static string PubHex(string priv)
    {
        var curve = SecNamedCurves.GetByName("secp256k1");
        var q = curve.G.Multiply(new BigInteger(1, Convert.FromHexString(priv))).Normalize();
        return Convert.ToHexString(q.GetEncoded(false)).ToLowerInvariant();
    }

    private static DidDocument Doc()
    {
        var vmId = Did + "#key-1";
        return new DidDocument
        {
            Id = Did,
            VerificationMethod = new List<VerificationMethodEntry>
            {
                new() { Id = vmId, Type = "EcdsaSecp256k1VerificationKey2019", Controller = Did, PublicKeyHex = PubHex(Priv) }
            },
            AssertionMethod = new List<string> { vmId }
        };
    }

    private static string Token()
    {
        string B64(object o) => Util.Base64UrlEncode(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(o)));
        var header = new Dictionary<string, object> { ["typ"] = "vc+jwt", ["alg"] = "ES256K", ["kid"] = Did + "#key-1" };
        var payload = new Dictionary<string, object>
        {
            ["vc"] = new Dictionary<string, object>
            {
                ["@context"] = new[] { "https://www.w3.org/ns/credentials/v2" },
                ["type"] = new[] { "VerifiableCredential" },
                ["issuer"] = Did
            },
            ["iss"] = Did,
            ["iat"] = 1700000000L
        };
        var signingInput = B64(header) + "." + B64(payload);
        var digest = Canonicalizer.ComputeDigest(Encoding.UTF8.GetBytes(signingInput));
        return signingInput + "." + Util.Base64UrlEncode(EcdsaSigner.Sign(digest, Priv)[..64]);
    }

    [Fact]
    public void Verify_Offline_WithInjectedResolver_Passes()
    {
        var cred = JwtCredential.ParseJwtCredential(Token());
        cred.Verify(CredentialOpts.WithOffline(), CredentialOpts.WithResolver(new MapResolver(Doc())));
    }

    [Fact]
    public void Verify_Offline_WithoutResolver_Throws()
    {
        var cred = JwtCredential.ParseJwtCredential(Token());
        var ex = Assert.Throws<InvalidOperationException>(() => cred.Verify(CredentialOpts.WithOffline()));
        Assert.Contains("offline verification requires an injected resolver", ex.Message);
    }

    // A P-256 issuer is described by a Multikey VM, a secp256k1 one by publicKeyHex.
    private static DidDocument IssuerDoc(string did, bool p256)
    {
        var vmId = did + "#key-1";
        var vm = p256
            ? new VerificationMethodEntry
            {
                Id = vmId, Type = "Multikey", Controller = did,
                PublicKeyMultibase = Multikey.EncodeP256(P256Signer.PublicFromPrivate(Priv))
            }
            : new VerificationMethodEntry
            {
                Id = vmId, Type = "EcdsaSecp256k1VerificationKey2019", Controller = did, PublicKeyHex = PubHex(Priv)
            };
        return new DidDocument
        {
            Id = did,
            VerificationMethod = new List<VerificationMethodEntry> { vm },
            AssertionMethod = new List<string> { vmId }
        };
    }

    [Theory]
    [InlineData(false, "ES256K", "secp256k1")]
    [InlineData(true, "ES256", "secp256r1")]
    public void NewJwtCredential_AddProof_Verify_RoundTrip(bool p256, string wantAlg, string curveName)
    {
        var resolver = new MapResolver(IssuerDoc(Did, p256));
        var halfN = SecNamedCurves.GetByName(curveName).N.ShiftRight(1);
        var contents = new CredentialContents
        {
            Context = new List<object> { "https://www.w3.org/ns/credentials/v2" },
            Id = "urn:uuid:1",
            Issuer = Did,
            Types = new List<string> { "VerifiableCredential" },
            Subject = new List<Subject> { new() { Id = "did:example:subject" } },
            ValidFrom = new DateTime(2025, 1, 1, 0, 0, 0, DateTimeKind.Utc)
        };

        // ECDSA nonces are random: repeat so a missing low-S normalization shows.
        for (var i = 0; i < 8; i++)
        {
            var cred = JwtCredential.NewJwtCredential(contents, CredentialOpts.WithResolver(resolver));
            // AddProof(hex) is secp256k1 only (as in Go); P-256 signs through a provider.
            if (p256) cred.AddProofByProvider(P256Provider.FromHex(Priv));
            else cred.AddProof(Priv);
            var token = (string)cred.Serialize();
            var parts = token.Split('.');

            using var header = JsonDocument.Parse(Util.Base64UrlDecode(parts[0]));
            Assert.Equal(wantAlg, header.RootElement.GetProperty("alg").GetString());
            Assert.Equal(Did + "#key-1", header.RootElement.GetProperty("kid").GetString());

            // Go VerifyECDSA accepts exactly 64-byte r||s; Go signers emit low-S.
            var sig = Util.Base64UrlDecode(parts[2]);
            Assert.Equal(64, sig.Length);
            Assert.True(new BigInteger(1, sig, 32, 32).CompareTo(halfN) <= 0, "signature is not low-S");

            JwtCredential.ParseJwtCredential(token)
                .Verify(CredentialOpts.WithOffline(), CredentialOpts.WithResolver(resolver));
        }
    }

    // Issued by Go (6e9fde1) vc.NewJWTCredential + AddProofByProvider (DefaultProvider /
    // P256ProviderFromHex) over a StaticResolver with the same key and VM shapes as
    // IssuerDoc. The .NET-issued tokens of the round-trip test above were checked the
    // other way with Go vc.ParseJWTCredential(WithVerifyProof) on the same setup.
    private const string GoIssuedK1 =
        "eyJhbGciOiJFUzI1NksiLCJraWQiOiJkaWQ6ZXhhbXBsZTppbnRlcm9wI2tleS0xIiwidHlwIjoiSldUIn0.eyJpYXQiOjE3MzU2ODk2MDAsImlzcyI6ImRpZDpleGFtcGxlOmludGVyb3AiLCJqdGkiOiJ1cm46dXVpZDoxIiwibmJmIjoxNzM1Njg5NjAwLCJzdWIiOiJkaWQ6ZXhhbXBsZTpzdWJqZWN0IiwidmMiOnsiQGNvbnRleHQiOlsiaHR0cHM6Ly93d3cudzMub3JnL25zL2NyZWRlbnRpYWxzL3YyIl0sImNyZWRlbnRpYWxTdWJqZWN0Ijp7ImlkIjoiZGlkOmV4YW1wbGU6c3ViamVjdCJ9LCJpZCI6InVybjp1dWlkOjEiLCJpc3N1ZXIiOiJkaWQ6ZXhhbXBsZTppbnRlcm9wIiwidHlwZSI6IlZlcmlmaWFibGVDcmVkZW50aWFsIiwidmFsaWRGcm9tIjoiMjAyNS0wMS0wMVQwMDowMDowMFoifX0.9e8tNUMZzpsX269A5P7qM7XxQnmXCuSEdA48G_IBmm4u6EWh1s2TJNc8bksA4-9fjcB1Gth5kzA7ldo4rbhwvw";
    private const string GoIssuedP256 =
        "eyJhbGciOiJFUzI1NiIsImtpZCI6ImRpZDpleGFtcGxlOmludGVyb3Aja2V5LTEiLCJ0eXAiOiJKV1QifQ.eyJpYXQiOjE3MzU2ODk2MDAsImlzcyI6ImRpZDpleGFtcGxlOmludGVyb3AiLCJqdGkiOiJ1cm46dXVpZDoxIiwibmJmIjoxNzM1Njg5NjAwLCJzdWIiOiJkaWQ6ZXhhbXBsZTpzdWJqZWN0IiwidmMiOnsiQGNvbnRleHQiOlsiaHR0cHM6Ly93d3cudzMub3JnL25zL2NyZWRlbnRpYWxzL3YyIl0sImNyZWRlbnRpYWxTdWJqZWN0Ijp7ImlkIjoiZGlkOmV4YW1wbGU6c3ViamVjdCJ9LCJpZCI6InVybjp1dWlkOjEiLCJpc3N1ZXIiOiJkaWQ6ZXhhbXBsZTppbnRlcm9wIiwidHlwZSI6IlZlcmlmaWFibGVDcmVkZW50aWFsIiwidmFsaWRGcm9tIjoiMjAyNS0wMS0wMVQwMDowMDowMFoifX0.O2RCZ0VRHZH-heA6346MpJQcpHZU3KEjhWOAx_9UxZ03KPy4ECbynM5HUi_bM9Cos_CjTjAxUzDpEGICjygqNA";

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void GoIssuedJwtCredential_VerifiesInDotNet(bool p256)
    {
        var resolver = new MapResolver(IssuerDoc("did:example:interop", p256));
        JwtCredential.ParseJwtCredential(p256 ? GoIssuedP256 : GoIssuedK1)
            .Verify(CredentialOpts.WithOffline(), CredentialOpts.WithResolver(resolver));
    }

    // Go refuseOverwrite: re-signing is refused unless WithReplaceProof is passed.
    [Fact]
    public void AddProof_OnAlreadySignedCredential_RefusedWithoutReplaceProof()
    {
        var resolver = new MapResolver(IssuerDoc(Did, p256: false));
        var contents = new CredentialContents
        {
            Context = new List<object> { "https://www.w3.org/ns/credentials/v2" },
            Id = "urn:uuid:1",
            Issuer = Did,
            Types = new List<string> { "VerifiableCredential" },
            Subject = new List<Subject> { new() { Id = "did:example:subject" } },
            ValidFrom = new DateTime(2025, 1, 1, 0, 0, 0, DateTimeKind.Utc)
        };
        var cred = JwtCredential.NewJwtCredential(contents, CredentialOpts.WithResolver(resolver));
        cred.AddProof(Priv);
        var first = (string)cred.Serialize();

        var ex = Assert.Throws<InvalidOperationException>(() => cred.AddProof(Priv));
        Assert.Contains("already signed", ex.Message);

        // WithReplaceProof allows it and produces a valid (re-)signed token.
        cred.AddProof(Priv, CredentialOpts.WithReplaceProof());
        JwtCredential.ParseJwtCredential((string)cred.Serialize())
            .Verify(CredentialOpts.WithOffline(), CredentialOpts.WithResolver(resolver));
        Assert.NotNull(first);
    }

    private sealed class MapResolver : IDidDocumentResolver
    {
        private readonly DidDocument _doc;
        public MapResolver(DidDocument doc) => _doc = doc;
        public DidDocument ResolveDocument(string did) => _doc;
    }
}
