using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using Pila.CredentialSdk.DidComm.Credential.Common.Compression;
using Pila.CredentialSdk.DidComm.Credential.Common.CredentialStatus;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.JsonMap;
using Pila.CredentialSdk.DidComm.Credential.Common.SdJwt;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Proofs;

/// <summary>Differences from Go v1.14.1 found by comparing the rows no earlier audit had run (modules 3 and 4).</summary>
public class Verify34Tests
{
    // go-cbor-variants.json: ecdsa-sd-2023 proof values re-encoded with indefinite lengths, tags and null, all of
    // which Go v1.14.1 verifies; "six" (a sixth element) it refuses.
    [Fact]
    public void EcdsaSdProofValue_ReadsTheCborGoReads()
    {
        using var fixture = JsonDocument.Parse(File.ReadAllText(
            Path.Combine(AppContext.BaseDirectory, "Credential", "Common", "Proofs", "go-cbor-variants.json")));
        var resolver = new StaticDidResolver(DidDocument.Parse(fixture.RootElement.GetProperty("did").GetRawText()));
        JsonMap Map(JsonElement e) => e.Deserialize<JsonMap>()!;

        foreach (var set in new[] { "base", "derived" })
        {
            foreach (var doc in fixture.RootElement.GetProperty(set).EnumerateArray())
            {
                Assert.True(Map(doc).VerifyProof(resolver));
            }
        }
        Assert.ThrowsAny<Exception>(() => Map(fixture.RootElement.GetProperty("six")).VerifyProof(resolver));
    }

    [Fact]
    public void RawVerify_CountsTheLeftmost32BytesOfALongerDigest()
    {
        const string key = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";
        var digest = SHA256.HashData("x"u8.ToArray());
        var signature = P256Signer.Sign(digest, key);
        var pub = P256Signer.PublicFromPrivate(key);
        Assert.True(EcdsaRawVerifier.VerifyP256(pub, [.. digest, 1, 2], signature));
        Assert.False(EcdsaRawVerifier.Verify(pub, digest[..31], signature));
        Assert.False(EcdsaRawVerifier.Verify(pub, [], signature));
    }

    // Go's http.Client: redirects followed (the tenth refused), gzip, no size limit; base + "/" + DID as written.
    [Fact]
    public void DidResolver_FetchesAsGosHttpClient()
    {
        using var stub = new HttpStub((path, response) =>
        {
            if (path.StartsWith("/r/", StringComparison.Ordinal) && int.Parse(path.Split('/')[2]) is var left and > 0)
            {
                response.Redirect($"/r/{left - 1}");
                return [];
            }
            var id = path.StartsWith("/big", StringComparison.Ordinal) ? new string('a', 2 << 20) : path;
            if (path.StartsWith("/null", StringComparison.Ordinal)) return "null"u8.ToArray();
            var body = JsonSerializer.SerializeToUtf8Bytes(new { id });
            if (!path.StartsWith("/gz", StringComparison.Ordinal)) return body;
            response.AddHeader("Content-Encoding", "gzip");
            return Gzip.Compress(body);
        });
        DidDocument Resolve(string path, string did, int? max = null) =>
            (max == null
                ? new VerificationMethodResolver(stub.Url + path, allowPrivateHosts: true)
                : new VerificationMethodResolver(stub.Url + path, allowPrivateHosts: true) { MaxResponseBytes = max.Value })
            .ResolveDocument(did);

        Assert.Equal("/r/0", Resolve("r", "9").Id);
        Assert.Throws<HttpRequestException>(() => Resolve("r", "10"));
        Assert.Equal("/gz/d", Resolve("gz", "d").Id);
        Assert.Equal("", Resolve("null", "d").Id);
        Assert.Equal("/x//d", Resolve("x/", "d").Id);
        Assert.Equal(2 << 20, Resolve("big", "d").Id.Length);
        Assert.Throws<InvalidOperationException>(() => Resolve("big", "d", 1 << 20));
    }

    [Fact]
    public void StatusClient_ReadsAMissingDataAsGo_UnlessRequired()
    {
        using var stub = new HttpStub((path, response) =>
        {
            if (path == "/moved") { response.Redirect("/empty"); return []; }
            return System.Text.Encoding.UTF8.GetBytes(path switch
            {
                "/null" => "null",
                "/upper" => "{\"DATA\":{\"id\":\"u\"}}",
                "/nosubject" => "{\"data\":{\"credentialSubject\":null}}",
                _ => "{}",
            });
        });
        var client = new StatusListClient(allowPrivateHosts: true);
        foreach (var path in new[] { "empty", "null", "nosubject", "moved" })
        {
            Assert.False(client.FetchAndCheckRevocation(stub.Url + path, 0));
        }
        Assert.Equal("u", client.FetchStatusListCredential(stub.Url + "upper").Data.Id);
        var strict = new StatusListClient(allowPrivateHosts: true) { RequireData = true };
        Assert.Throws<InvalidOperationException>(() => strict.FetchStatusListCredential(stub.Url + "empty"));
    }

    [Fact]
    public void MapHelpers_ReadANullMapAsEmpty()
    {
        var (fields, rest) = U.SplitJsonObj(null, "a");
        Assert.Empty(fields);
        Assert.Empty(rest);
        Assert.Empty(U.CopyExcept(null, "a"));
        Assert.Null(U.Select(null, "a")["a"]);
    }

    // Go ES256K.Sign and NewDefaultProvider take a 32-byte scalar only.
    [Theory]
    [InlineData("01")]
    [InlineData("004c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318")]
    public void Secp256k1HexSigning_RefusesAKeyThatIsNot32Bytes(string key) =>
        Assert.Throws<InvalidOperationException>(() => EcdsaSigner.Sign(new byte[32], key));

    // util.TimeWrapper: expectations from Go v1.14.1.
    [Theory]
    [InlineData("2024-01-02T03:04:05.000Z", 1704164645)]
    [InlineData("2024-01-02T03:04:05+07:00", 1704139445)]
    [InlineData("2024-01-02T03:04:05", 1704164645)]
    public void TimeWrapper_WritesBackWhatItRead(string text, long unix)
    {
        var time = JsonSerializer.Deserialize<TimeWrapper>($"\"{text}\"")!;
        Assert.Equal(unix, time.Time.ToUnixTimeSeconds());
        Assert.Equal(text, time.FormatToString());
        Assert.Equal(text, JsonSerializer.Deserialize<string>(JsonSerializer.Serialize(time)));
    }

    [Fact]
    public void TimeWrapper_NullInvalidAndConstructed()
    {
        Assert.Null(JsonSerializer.Deserialize<TimeWrapper>("null"));
        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<TimeWrapper>("\"2024-01-02\""));
        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<TimeWrapper>("1"));
        Assert.Equal("2023-11-14T22:13:20.5Z",
            new TimeWrapper(DateTimeOffset.FromUnixTimeMilliseconds(1700000000500)).FormatToString());
    }

    [Fact]
    public void StaticResolver_AddsWhileResolving()
    {
        var resolver = new StaticDidResolver(new DidDocument { Id = "did:x:0" });
        Parallel.For(0, 2000, i =>
        {
            resolver.Add(new DidDocument { Id = $"did:x:{i % 50}" });
            Assert.Equal("did:x:0", resolver.ResolveDocument("did:x:0").Id);
        });
    }

    [Fact]
    public void JwsProof_TakesTheSignersAlgorithm()
    {
        var map = JsonSerializer.Deserialize<JsonMap>(
            "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\"],\"type\":[\"VerifiableCredential\"],\"issuer\":\"did:x:a\"}")!;
        var signer = Pila.CredentialSdk.DidComm.Credential.Common.Signers.P256Provider.FromHex(
            "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
        map.AddJwsProof(signer, "did:x:a#p", "assertionMethod");
        var header = map.Proofs()[0].Jws!.Split('.')[0];
        Assert.Contains("\"ES256\"", System.Text.Encoding.UTF8.GetString(U.Base64UrlDecode(header)));
        Assert.True(map.VerifyProof(new StaticDidResolver(VerificationMethodBuilder.NewDidDocument(
            "did:x:a", VerificationMethodBuilder.NewP256Vm("did:x:a", "p", signer.PublicKey!)))));
    }

    [Fact]
    public void SdJwtPresentation_TakesNoDisclosureList() =>
        Assert.Equal("jwt~", SdJwt.BuildSdJwtPresentation("jwt", null));
}

/// <summary>A local HTTP server: the handler gets the request path and returns the body.</summary>
internal sealed class HttpStub : IDisposable
{
    private readonly HttpListener _listener = new();
    public string Url { get; }

    public HttpStub(Func<string, HttpListenerResponse, byte[]> handle)
    {
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        Url = $"http://127.0.0.1:{((IPEndPoint)probe.LocalEndpoint).Port}/";
        probe.Stop();
        _listener.Prefixes.Add(Url);
        _listener.Start();
        _ = Task.Run(async () =>
        {
            while (_listener.IsListening)
            {
                HttpListenerContext context;
                try { context = await _listener.GetContextAsync(); }
                catch (Exception) { return; }
                try
                {
                    var body = handle(context.Request.RawUrl!, context.Response);
                    context.Response.OutputStream.Write(body);
                    context.Response.Close();
                }
                catch (Exception e) when (e is HttpListenerException or IOException) { }
            }
        });
    }

    public void Dispose() => _listener.Close();
}
