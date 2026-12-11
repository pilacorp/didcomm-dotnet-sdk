using Xunit;
using System.Net;
using System.Text;
using Org.BouncyCastle.Crypto.Parameters;
using Pila.CredentialSdk.DidComm.Credential.DigitalCredential;
using Pila.CredentialSdk.DidComm.Credential.Jose;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.DigitalCredential;

internal static class Shared
{
    public const string Iss = "https://issuer.example";
    public const string Vct = "urn:example:pid";
    public const string Aud = "https://verifier.example";
    public const string Nonce = "n-1";
    public static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1700000100);

    // The keys of the Go vector program: d = 11 and d = 22 on P-256.
    public static readonly ECPrivateKeyParameters IssuerKey = EcKeys.PrivateKey(EcKeys.P256, [11]);
    public static readonly ECPrivateKeyParameters HolderPrivate = EcKeys.PrivateKey(EcKeys.P256, [22]);
    public static readonly ECPublicKeyParameters IssuerPublic = EcKeys.PublicKeyOf(IssuerKey);
    public static readonly ECPublicKeyParameters HolderPublic = EcKeys.PublicKeyOf(HolderPrivate);
    public static readonly IssuerSigningKey Signing = new(JwsSigner.PrivateKey(IssuerKey), IssuerPublic, "k1");
    public static readonly IJwsSigner HolderSigner = JwsSigner.PrivateKey(HolderPrivate);
    public static readonly IIssuerKeyResolver Issuers = new Resolver(_ => [new IssuerPublicKey("k1", IssuerPublic)]);

    public sealed class Resolver(Func<string, IReadOnlyList<IssuerPublicKey>> keys) : IIssuerKeyResolver
    {
        public List<string> Asked { get; } = [];

        public Task<IReadOnlyList<IssuerPublicKey>> GetKeysAsync(string iss, CancellationToken cancellationToken = default)
        {
            Asked.Add(iss);
            return Task.FromResult(keys(iss));
        }
    }

    public sealed class Status(Func<StatusRef, byte> get) : IStatusChecker
    {
        public List<StatusRef> Asked { get; } = [];

        public Task<byte> GetStatusAsync(StatusRef reference, string iss, CancellationToken cancellationToken = default)
        {
            Asked.Add(reference);
            return Task.FromResult(get(reference));
        }
    }

    public static Dictionary<string, object?> Obj(string json) => JoseJson.DecodeObject(Encoding.UTF8.GetBytes(json));

    public static string ToJson(object? value) => Encoding.UTF8.GetString(JoseJson.Encode(value));

    public static object?[] P(params object?[] path) => path;

    public static IReadOnlyList<IReadOnlyList<object?>> Paths(params object?[][] paths) => paths;

    public static string B64(string json) => JoseJson.EncodeSegment(Encoding.UTF8.GetBytes(json));

    public static string Digest(string disclosure) => KeyBinding.SdHash(disclosure);

    /// <summary>A token of any shape, signed with the issuer key.</summary>
    public static string Token(string payload, string[]? disclosures = null, string header = "{\"alg\":\"ES256\",\"typ\":\"dc+sd-jwt\",\"kid\":\"k1\"}",
        ECPrivateKeyParameters? key = null)
    {
        var input = B64(header) + "." + B64(payload);
        var digest = System.Security.Cryptography.SHA256.HashData(Encoding.ASCII.GetBytes(input));
        var signer = new Org.BouncyCastle.Crypto.Signers.ECDsaSigner();
        signer.Init(true, key ?? IssuerKey);
        var rs = signer.GenerateSignature(digest);
        var signature = new byte[64];
        var r = rs[0].ToByteArrayUnsigned();
        var s = rs[1].ToByteArrayUnsigned();
        r.CopyTo(signature, 32 - r.Length);
        s.CopyTo(signature, 64 - s.Length);
        return input + "." + JoseJson.EncodeSegment(signature) + "~" + string.Concat((disclosures ?? []).Select(d => d + "~"));
    }

    public static string Plain(string extra = "") => $"{{\"iss\":\"{Iss}\",\"vct\":\"{Vct}\"{extra}}}";

    public static Task<VerifyResult> Verify(string compact, VerifyOptions? options = null, IIssuerKeyResolver? issuers = null) =>
        DcCredential.Parse(compact).VerifyAsync(issuers ?? Issuers, options ?? new VerifyOptions { Now = Now });

    public static async Task<DigitalCredentialException> Rejects(string code, string compact, VerifyOptions? options = null,
        IIssuerKeyResolver? issuers = null)
    {
        var e = await Assert.ThrowsAsync<DigitalCredentialException>(() => Verify(compact, options, issuers));
        Assert.True(code == e.Code, $"want {code}, got {e.Message}");
        return e;
    }

    public static void IsJose(JoseError code, Exception? e)
    {
        for (; e != null; e = e.InnerException)
            if (e is JoseException j && j.Code == code) return;
        Assert.Fail("not " + code);
    }

    public static IssueRequest Request(Dictionary<string, object?>? claims = null, IReadOnlyList<IReadOnlyList<object?>>? disclose = null) =>
        new() { Issuer = Iss, Vct = Vct, Claims = claims, Disclose = disclose };

    public static async Task<DcCredential> Issue(IssueRequest request) => await DcCredential.IssueAsync(request, Signing);

    /// <summary>The signed payload of a compact SD-JWT.</summary>
    public static Dictionary<string, object?> Payload(DcCredential c) =>
        JoseJson.DecodeObject(Jws.Verify(c.Serialize().Split('~')[0], IssuerPublic).Payload);

    public static List<Disclosure> Disclosures(DcCredential c) =>
        SelectiveDisclosure.Split(c.Serialize()).Disclosures.Select(SelectiveDisclosure.ParseDisclosure).ToList();

    public static KeyBindingRequest Binding() => new() { Signer = HolderSigner, Audience = Aud, Nonce = Nonce, IssuedAt = Now };

    public static VerifyOptions Bound => new() { Now = Now, Audience = Aud, Nonce = Nonce };

    /// <summary>An in-memory server: no socket is opened.</summary>
    public sealed class Stub(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<HttpRequestMessage> Requests { get; } = [];

        public HttpClient Client => new(this);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            lock (Requests) Requests.Add(request);
            await Task.Yield();
            var response = respond(request);
            response.RequestMessage = request;
            return response;
        }
    }

    public static HttpResponseMessage Response(string body, string? contentType = "application/json", HttpStatusCode status = HttpStatusCode.OK,
        params (string Name, string Value)[] headers) => Response(Encoding.UTF8.GetBytes(body), contentType, status, headers);

    public static HttpResponseMessage Response(byte[] body, string? contentType = "application/json", HttpStatusCode status = HttpStatusCode.OK,
        params (string Name, string Value)[] headers)
    {
        var response = new HttpResponseMessage(status) { Content = new ByteArrayContent(body) };
        if (contentType != null) response.Content.Headers.TryAddWithoutValidation("Content-Type", contentType);
        foreach (var (name, value) in headers) response.Headers.TryAddWithoutValidation(name, value);
        return response;
    }

    public static HttpResponseMessage Redirect(string location, params (string Name, string Value)[] headers) =>
        Response("", null, HttpStatusCode.Found, [("Location", location), .. headers]);
}
