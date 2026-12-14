using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Tests.Credential.Common.Signers;
using Xunit;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.VerificationMethod;

/// <summary>A one-response-per-request HTTP stub on loopback.</summary>
internal sealed class HttpStub : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    public string Url { get; }
    public List<string> Requests { get; } = new();

    public HttpStub(int status, string body)
    {
        _listener.Start();
        Url = $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";
        _ = Task.Run(async () =>
        {
            while (true)
            {
                using var client = await _listener.AcceptTcpClientAsync();
                var stream = client.GetStream();
                var buffer = new byte[4096];
                var n = await stream.ReadAsync(buffer);
                Requests.Add(Encoding.ASCII.GetString(buffer, 0, n).Split("\r\n")[0]);
                var payload = Encoding.UTF8.GetBytes(body);
                await stream.WriteAsync(Encoding.ASCII.GetBytes(
                    $"HTTP/1.1 {status} X\r\nContent-Length: {payload.Length}\r\nConnection: close\r\n\r\n"));
                await stream.WriteAsync(payload);
            }
        });
    }

    public void Dispose() => _listener.Stop();
}

public class KeyAndVmParityTests
{
    private const string Did = "did:ex:a";
    private const string GoMultikey = "zDnaepBuvsQ8cpsWrVKw8fbpGpvPeNSjVPTWoq6cRqaYzBKVP";
    private const string GoSecretMultikey = "z42twTcNeSYcnqg1FLuSFs2bsGH3ZqbRHFmvS9XMsYhjxvHN";

    private static byte[] Point(string crv, int k, bool compressed) =>
        VerificationMethodMaterial.Domain(crv).G.Multiply(Org.BouncyCastle.Math.BigInteger.ValueOf(k)).Normalize().GetEncoded(compressed);

    private static Jwk EcJwk(string crv, int k)
    {
        var p = Point(crv, k, false);
        var size = (p.Length - 1) / 2;
        return new Jwk { Kty = "EC", Crv = crv, X = U.Base64UrlEncode(p[1..(1 + size)]), Y = U.Base64UrlEncode(p[(1 + size)..]) };
    }

    private static VerificationMethodEntry Hex(string id) =>
        new() { Id = id, PublicKeyHex = Convert.ToHexString(Point("secp256k1", 2, true)) };

    private static DidDocument Doc(params string[] fragments) =>
        VerificationMethodBuilder.NewDidDocument(Did, fragments.Select(f => Hex(Did + "#" + f)).ToArray());

    // Go's own output for the same documents (govec): N is read with Sscanf, ties go to the larger id.
    [Theory]
    [InlineData("key-2", "key-2")]
    [InlineData("key-2abc", "key-2abc")]
    [InlineData("key- 3", "key- 3")]
    [InlineData("key-+4", "key-+4")]
    [InlineData("key--5", "key-1")]
    [InlineData("key-abc", "key-1")]
    [InlineData("key-", "key-1")]
    [InlineData("key-007", "key-007")]
    [InlineData("key-1_000", "key-1_000")]
    [InlineData("key-0x10", "key-1")]
    [InlineData("key-99999999999999999999", "key-1")]
    public void SelectLatest_MatchesGo(string fragment, string want) =>
        Assert.Equal(Did + "#" + want,
            ResolveSigningVm.SelectLatestActiveVmForPurpose(Doc(fragment, "key-1", "a"), "assertionMethod").Id);

    [Fact]
    public void Selection()
    {
        Assert.Equal(Did + "#key-10", ResolveSigningVm.SelectLatestActiveVmForPurpose(Doc("key-10", "key-9"), "authentication").Id);
        Assert.Equal(Did + "#b", ResolveSigningVm.SelectLatestActiveVmForPurpose(Doc("b", "a"), "authentication").Id);
        Assert.Throws<InvalidOperationException>(() => ResolveSigningVm.SelectLatestActiveVmForPurpose(Doc("a"), "keyAgreement"));
        Assert.Throws<ArgumentNullException>(() => ResolveSigningVm.SelectLatestActiveVmForPurpose(null!, "authentication"));
        Assert.Throws<ArgumentNullException>(() => ResolveSigningVm.EnsureVmAuthorizedForPurpose(null!, "x", "authentication"));
        Assert.Equal(VerificationMethodKeyKind.Unknown, VerificationMethodKeyKindExtensions.FromEntry(null));

        var doc = Doc("key-1", "key-2");
        foreach (var kid in new[] { "key-1", "#key-1", Did + "#key-1" })
        {
            Assert.Equal(Did + "#key-1", ResolveSigningVm.SelectVmForPurpose(doc, "authentication", kid).Id);
        }
        Assert.Equal(Did + "#key-2", ResolveSigningVm.SelectVmForPurpose(doc, "authentication", "").Id);
        Assert.Throws<InvalidOperationException>(() => ResolveSigningVm.SelectVmForPurpose(doc, "authentication", "key-3"));

        doc.VerificationMethod.Add(new VerificationMethodEntry { Id = Did + "#key-3", PublicKeyMultibase = GoMultikey });
        doc.AssertionMethod!.Add("#key-3");
        var resolver = new StaticDidResolver(doc);
        Assert.Equal(Did + "#key-3", ResolveSigningVm.ResolveVerificationMethodUrlForKey(Did, "assertionMethod", VerificationMethodKeyKind.P256, resolver));
        Assert.Equal(Did + "#key-2", ResolveSigningVm.ResolveVerificationMethodUrlForKey(Did, "assertionMethod", VerificationMethodKeyKind.Secp256k1, resolver));
        Assert.Throws<InvalidOperationException>(() => ResolveSigningVm.ResolveVerificationMethodUrlForKey(Did, "assertionMethod", VerificationMethodKeyKind.Rsa, resolver));
        Assert.Throws<InvalidOperationException>(() => ResolveSigningVm.ResolveVerificationMethodUrlForKey(Did, "assertionMethod", VerificationMethodKeyKind.P256, null));

        Assert.Equal("did:x", ResolveSigningVm.DidFromVerificationMethodUrl("did:x#a#b"));
        foreach (var bad in new[] { "", "did:x", "#a", "http://x#a" })
        {
            Assert.Throws<InvalidOperationException>(() => ResolveSigningVm.DidFromVerificationMethodUrl(bad));
        }
        Assert.Throws<InvalidOperationException>(() => ResolveSigningVm.FindVerificationMethod(doc, ""));
        Assert.Throws<InvalidOperationException>(() => ResolveSigningVm.FindVerificationMethod(null!, Did + "#key-1"));
    }

    [Fact]
    public void Signing_PinnedOtherDid_AndFutureRevocation()
    {
        var other = VerificationMethodBuilder.NewDidDocument("did:ex:b", Hex("did:ex:b#key-1"));
        var resolver = new StaticDidResolver(Doc("key-1"), other);
        Assert.Equal("did:ex:b#key-1", ResolveSigningVm.Resolve(Did, "assertionMethod", "did:ex:b#key-1", resolver).Url);
        other.VerificationMethod[0].Revoked = "2999-01-01T00:00:00Z";
        Assert.Contains("was revoked at", Assert.Throws<InvalidOperationException>(() =>
            ResolveSigningVm.Resolve("did:ex:b", "assertionMethod", "", resolver)).Message);
        other.VerificationMethod[0].Revoked = null;
        other.AssertionMethod = [];
        Assert.Contains("not granted purpose", Assert.Throws<InvalidOperationException>(() =>
            ResolveSigningVm.Resolve("did:ex:b", "assertionMethod", "key-1", resolver)).Message);
    }

    [Fact]
    public void Selection_RevokedAndPurposeLists()
    {
        var doc = Doc("key-2", "key-1");
        doc.VerificationMethod[0].Revoked = "2024-01-01T00:00:00Z";
        Assert.Equal(Did + "#key-1", ResolveSigningVm.SelectDefaultSigningVm(doc, "authentication").Id);
        doc.VerificationMethod[1].Revoked = "2024-01-01T00:00:00Z";
        Assert.Contains("no active", Assert.Throws<InvalidOperationException>(() =>
            ResolveSigningVm.SelectDefaultSigningVm(doc, "authentication")).Message);
        doc.Authentication = [];
        Assert.Contains("no verification methods listed", Assert.Throws<InvalidOperationException>(() =>
            ResolveSigningVm.SelectDefaultSigningVm(doc, "authentication")).Message);

        var single = Doc("only"); // one method: taken directly, still checked
        Assert.Equal(Did + "#only", ResolveSigningVm.Resolve(Did, "authentication", "", new StaticDidResolver(single)).Url);
        single.Authentication = [];
        Assert.Throws<InvalidOperationException>(() => ResolveSigningVm.Resolve(Did, "authentication", "", new StaticDidResolver(single)));

        Assert.True(RevocationReasons.IsHardRevocationReason("keyCompromise"));
        foreach (var soft in new[] { RevocationReasons.Superseded, "KeyCompromise", "", null })
        {
            Assert.False(RevocationReasons.IsHardRevocationReason(soft));
        }
    }

    [Fact]
    public void KeyKinds()
    {
        VerificationMethodKeyKind Kind(VerificationMethodEntry vm) => VerificationMethodKeyKindExtensions.FromEntry(vm);
        Assert.Equal(VerificationMethodKeyKind.Secp256k1, Kind(new() { Type = "Multikey", PublicKeyHex = "02" })); // type ignored
        Assert.Equal(VerificationMethodKeyKind.Secp256k1, Kind(new() { PublicKeyJwk = EcJwk("secp256k1", 2) }));
        Assert.Equal(VerificationMethodKeyKind.P256, Kind(new() { PublicKeyJwk = EcJwk("P-256", 2) }));
        Assert.Equal(VerificationMethodKeyKind.P256, Kind(new() { PublicKeyMultibase = GoMultikey }));
        Assert.Equal(VerificationMethodKeyKind.Rsa, Kind(new() { PublicKeyJwk = new Jwk { Kty = "RSA" } }));
        Assert.Equal(VerificationMethodKeyKind.Unknown, Kind(new() { PublicKeyJwk = EcJwk("P-384", 2) }));
        Assert.Equal(VerificationMethodKeyKind.Unknown, Kind(new() { PublicKeyJwk = new Jwk { Kty = "OKP", Crv = "P-256" } }));
        var p384 = Multikey.Encode(VerificationMethodMaterial.EcPublicKeyFromJwk(EcJwk("P-384", 2)));
        Assert.Equal(VerificationMethodKeyKind.Unknown, Kind(new() { PublicKeyMultibase = p384 }));
    }

    [Fact]
    public void KeyMaterial()
    {
        foreach (var crv in new[] { "secp256k1", "P-256", "P-384" })
        {
            Assert.Equal(Point(crv, 7, false), VerificationMethodMaterial.EcPublicKeyFromJwk(EcJwk(crv, 7)).Q.GetEncoded(false));
        }
        // hex wins over the JWK
        var both = new VerificationMethodEntry { PublicKeyHex = "0x" + Convert.ToHexString(Point("secp256k1", 3, false)), PublicKeyJwk = EcJwk("P-256", 2) };
        Assert.Equal(Point("secp256k1", 3, false), VerificationMethodMaterial.EcPublicKeyFromEntry(both).Q.GetEncoded(false));
        Assert.Equal(Point("secp256k1", 3, false),
            VerificationMethodMaterial.Secp256k1PublicKeyFromHex(Convert.ToHexString(Point("secp256k1", 3, true))).Q.GetEncoded(false));

        var hybrid = Point("secp256k1", 3, false);
        hybrid[0] = (byte)(6 + (hybrid[^1] & 1));
        var offCurve = Point("secp256k1", 3, false);
        offCurve[^1] ^= 1;
        foreach (var bad in new[] { "zz", "00", "04" + new string('0', 10), Convert.ToHexString(hybrid), Convert.ToHexString(offCurve) })
        {
            Assert.Throws<InvalidOperationException>(() => VerificationMethodMaterial.Secp256k1PublicKeyFromHex(bad));
        }

        var off = EcJwk("P-256", 2);
        off.Y = EcJwk("P-256", 3).Y;
        var big = EcJwk("P-256", 2);
        big.X = U.Base64UrlEncode(new byte[33]);
        foreach (var bad in new[] { off, big, new Jwk { Kty = "EC", Crv = "P-521" }, new Jwk { Kty = "OKP", Crv = "Ed25519" }, null! })
        {
            Assert.Throws<InvalidOperationException>(() => VerificationMethodMaterial.EcPublicKeyFromJwk(bad));
        }
        Assert.Throws<InvalidOperationException>(() => VerificationMethodMaterial.P256PublicKeyFromJwk(EcJwk("P-384", 2)));
        Assert.Throws<InvalidOperationException>(() => VerificationMethodMaterial.EcPublicKeyFromEntry(new() { Id = "x" }));

        // a stripped leading zero is padded back
        var k = Enumerable.Range(1, 2000).First(i => Point("P-256", i, false)[1] == 0);
        var shortX = EcJwk("P-256", k);
        shortX.X = U.Base64UrlEncode(Point("P-256", k, false)[2..33]);
        Assert.Equal(Point("P-256", k, false), VerificationMethodMaterial.EcPublicKeyFromJwk(shortX).Q.GetEncoded(false));

        foreach (var bad in new[] { new Jwk { Kty = "EC", N = "AQAB", E = "AQAB" }, new Jwk { Kty = "RSA", E = "AQAB" }, new Jwk { Kty = "RSA", N = "AQAB", E = "!" } })
        {
            Assert.Throws<InvalidOperationException>(() => VerificationMethodMaterial.RsaPublicKeyFromJwk(bad));
        }
    }

    [Fact]
    public void Multikeys_MatchGo()
    {
        var pub = P256Signer.PublicFromPrivate(SignerProviderTests.P256Key);
        Assert.Equal(GoMultikey, Multikey.Encode(pub));
        var secret = Multikey.DecodeP256PrivateMultibase(GoSecretMultikey);
        Assert.Equal(SignerProviderTests.P256Key, Convert.ToHexString(secret.D.ToByteArrayUnsigned()).ToLowerInvariant());

        var p384 = VerificationMethodMaterial.EcPublicKeyFromJwk(EcJwk("P-384", 5));
        var encoded = Multikey.Encode(p384);
        Assert.Equal(p384.Q, Multikey.EcPublicKeyFromMultibase(encoded).Q);
        Assert.Equal(p384.Q, VerificationMethodMaterial.EcPublicKeyFromEntry(new() { PublicKeyMultibase = encoded }).Q);
        Assert.Throws<InvalidOperationException>(() => Multikey.PublicKeyFromMultibase(encoded));
        Assert.Throws<InvalidOperationException>(() => Multikey.PubToMultikeyBytes(VerificationMethodMaterial.EcPublicKeyFromJwk(EcJwk("secp256k1", 2))));

        string Mb(params byte[] raw) => Pila.CredentialSdk.DidComm.Credential.Common.Util.Multibase.EncodeBase58Btc(raw);
        foreach (var bad in new[]
                 {
                     Mb([0xed, 0x01, .. new byte[32]]), Mb([0xe7, 0x01, .. Point("secp256k1", 2, true)]),
                     Mb([0x80, 0x24, .. Point("P-256", 2, false)]), Mb(0x80), "uAAAA", "z0OIl", "z"
                 })
        {
            Assert.Throws<InvalidOperationException>(() => Multikey.EcPublicKeyFromMultibase(bad));
        }
        Assert.Throws<InvalidOperationException>(() => Multikey.DecodeP256PrivateMultibase(GoMultikey));
        Assert.Throws<InvalidOperationException>(() => Multikey.DecodeP256PrivateMultibase(Mb([0x86, 0x26, .. new byte[31]])));
    }

    // The Go builders produced these exact entries for the same keys.
    [Fact]
    public void Builders_MatchGo()
    {
        var go = DidDocument.Parse(SdJwtParityTests.Fixture("didDoc").GetRawText());
        var did = go.Id;
        var pub = P256Signer.PublicFromPrivate(SignerProviderTests.P256Key);
        using var rsa = VerificationMethodMaterial.RsaPublicKeyFromJwk(go.VerificationMethod[3].PublicKeyJwk!);
        var mine = VerificationMethodBuilder.NewDidDocument(did,
            VerificationMethodBuilder.NewSecp256k1Vm(did, "key-1", go.VerificationMethod[0].PublicKeyHex!),
            VerificationMethodBuilder.NewP256Vm(did, "key-2", pub),
            VerificationMethodBuilder.NewP256MultikeyVm(did, "key-3", pub),
            VerificationMethodBuilder.NewRsaVm(did, "key-4", rsa));

        string Entry(VerificationMethodEntry v) =>
            $"{v.Id}|{v.Type}|{v.Controller}|{v.PublicKeyHex}|{v.PublicKeyMultibase}|{v.PublicKeyJwk?.Kty}|{v.PublicKeyJwk?.Crv}|{v.PublicKeyJwk?.X}|{v.PublicKeyJwk?.Y}|{v.PublicKeyJwk?.N}|{v.PublicKeyJwk?.E}";
        Assert.Equal(go.VerificationMethod.Select(Entry), mine.VerificationMethod.Select(Entry));
        Assert.Equal(go.AssertionMethod, mine.AssertionMethod);
        Assert.Equal(go.Authentication, mine.Authentication);

        var p384 = VerificationMethodMaterial.EcPublicKeyFromJwk(EcJwk("P-384", 5));
        Assert.Throws<ArgumentException>(() => VerificationMethodBuilder.NewP256Vm(did, "k", p384));
        Assert.Throws<ArgumentException>(() => VerificationMethodBuilder.NewP256MultikeyVm(did, "k", p384));
        Assert.Throws<ArgumentNullException>(() => VerificationMethodBuilder.NewP256Vm(did, "k", null!));
    }

    [Fact]
    public void StaticResolver()
    {
        var resolver = new StaticDidResolver((DidDocument?)null, new DidDocument());
        Assert.Contains("unknown did", Assert.Throws<InvalidOperationException>(() => resolver.ResolveDocument("")).Message);
        Parallel.For(0, 200, i =>
        {
            resolver.Add(new DidDocument { Id = "did:ex:" + (i % 5) });
            resolver.ResolveDocument("did:ex:" + (i % 5));
        });
        var replacement = new DidDocument { Id = "did:ex:0" };
        resolver.Add(replacement);
        Assert.Same(replacement, resolver.ResolveDocument("did:ex:0"));
    }

    [Fact]
    public void HttpResolver_PathAndBody()
    {
        using var stub = new HttpStub(200, SdJwtParityTests.Fixture("didDoc").GetRawText());
        var resolver = new VerificationMethodResolver(stub.Url, allowPrivateHosts: true);
        Assert.Equal(4, resolver.ResolveDocument("did:nda:0xAb/c?d#e f=g&h+i$j@k;l,m").VerificationMethod.Count);
        // Go url.PathEscape of the same string
        Assert.Equal("GET /did:nda:0xAb%2Fc%3Fd%23e%20f=g&h+i$j@k%3Bl%2Cm HTTP/1.1", stub.Requests[0]);
        Assert.Contains("did is empty", Assert.Throws<InvalidOperationException>(() => resolver.ResolveDocument("")).Message);
    }

    // Printed by Go main's HTTPResolver against a recording server: a DID of "." or ".." is requested as written, not
    // collapsed into the base path as System.Uri does.
    [Theory]
    [InlineData("", ".", "/.")]
    [InlineData("", "..", "/..")]
    [InlineData("/api", ".", "/api/.")]
    [InlineData("/api", "..", "/api/..")]
    [InlineData("/a/b", "..", "/a/b/..")]
    [InlineData("/a/b", "...", "/a/b/...")]
    [InlineData("/a/b", "%2e", "/a/b/%252e")]
    [InlineData("/a/b", "a/..", "/a/b/a%2F..")]
    [InlineData("/api", "did:x:.", "/api/did:x:.")]
    public void HttpResolver_DotSegmentDid_IsRequestedAsWritten(string basePath, string did, string requested)
    {
        using var stub = new HttpStub(200, "{\"id\":\"x\"}");
        new VerificationMethodResolver(stub.Url + basePath, allowPrivateHosts: true).ResolveDocument(did);
        Assert.Equal($"GET {requested} HTTP/1.1", stub.Requests[0]);
    }

    [Theory]
    [InlineData(201, "{\"id\":\"did:x\"}")]
    [InlineData(404, "{}")]
    [InlineData(200, "not json")]
    [InlineData(200, "{\"@context\":\"https://www.w3.org/ns/did/v1\",\"id\":\"did:x\"}")]
    [InlineData(200, "{\"id\":\"did:x\",\"authentication\":[{\"id\":\"did:x#k\"}]}")]
    [InlineData(200, "{\"id\":\"did:x\",\"verificationMethod\":[{\"id\":\"did:x#k\",\"revoked\":\"yesterday\"}]}")]
    public void HttpResolver_Rejects(int status, string body)
    {
        using var stub = new HttpStub(status, body);
        Assert.ThrowsAny<Exception>(() => new VerificationMethodResolver(stub.Url, allowPrivateHosts: true).ResolveDocument("did:x"));
    }

    private sealed class Counting : HttpMessageHandler
    {
        public int Calls;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Calls++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"id\":\"did:x\",\"verificationMethod\":null}")
            });
        }
    }

    [Fact]
    public void HttpResolver_ClientOverride_AndNullMembers()
    {
        var handler = new Counting();
        var resolver = new VerificationMethodResolver("http://127.0.0.1:1", true, new HttpClient(handler));
        Assert.Empty(resolver.ResolveDocument("did:x").VerificationMethod);
        Assert.Equal(1, handler.Calls);
    }
}
