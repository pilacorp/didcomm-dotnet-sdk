using System.Text;
using Pila.CredentialSdk.DidComm.Credential.Jose;

namespace Pila.CredentialSdk.DidComm.Credential.DigitalCredential;

public sealed record IssuerMetadataResolverOptions
{
    /// <summary>Empty or null trusts every https issuer.</summary>
    public IReadOnlyList<string>? TrustedIssuerOrigins { get; init; }
    public RedirectPolicy Redirects { get; init; } = RedirectPolicy.SameOrigin;
    /// <summary>
    /// Null means the safe client. A client given here is trusted code: it brings its own address rules and must not
    /// follow redirects or decompress by itself.
    /// </summary>
    public HttpClient? HttpClient { get; init; }
    public bool DisableCache { get; init; }
}

/// <summary>
/// Issuer keys from JWT VC Issuer Metadata, /.well-known/jwt-vc-issuer (draft-ietf-oauth-sd-jwt-vc-19 §4). Retrieval
/// failures are <see cref="FetchException"/> and are never cached.
/// </summary>
public sealed class IssuerMetadataResolver : IIssuerKeyResolver
{
    private const string WellKnown = "/.well-known/jwt-vc-issuer";
    private const int MaxCacheBytes = 4 << 20;

    private readonly OriginList _trusted;
    private readonly FetchLimits _limits;
    private readonly HttpClient _client;
    private readonly bool _noCache;
    private readonly FreshCache<string, IssuerPublicKey[]> _cache;

    internal Func<DateTimeOffset> Now { get; set; } = () => DateTimeOffset.UtcNow;

    public IssuerMetadataResolver(IssuerMetadataResolverOptions? options = null) : this(options, MaxCacheBytes) { }

    internal IssuerMetadataResolver(IssuerMetadataResolverOptions? options, int cacheBytes)
    {
        options ??= new IssuerMetadataResolverOptions();
        _trusted = OriginList.Parse(options.TrustedIssuerOrigins, "issuermeta: TrustedIssuerOrigins");
        var follow = (options.Redirects ?? RedirectPolicy.SameOrigin).Rule("issuermeta: Redirects");
        _limits = new FetchLimits(64 << 10) { Follow = follow };
        _client = options.HttpClient ?? SafeHttp.DefaultClient;
        _noCache = options.DisableCache;
        _cache = new FreshCache<string, IssuerPublicKey[]>(cacheBytes);
    }

    public async Task<IReadOnlyList<IssuerPublicKey>> GetKeysAsync(string iss, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(iss)) throw new IssuerNotSupportedException("the credential has no iss; only https issuers are resolved");
        var (url, metadataUrl) = Metadata(iss);
        if (!_trusted.Covers(url)) throw new IssuerNotSupportedException("the origin of iss is not in TrustedIssuerOrigins");
        var sent = Now();
        if (_cache.TryGet(iss, sent, out var cached, out _)) return cached.ToArray();
        var (keys, expires) = await FetchAsync(iss, metadataUrl, sent, cancellationToken).ConfigureAwait(false);
        if (!_noCache)
        {
            var size = 222 + iss.Length + keys.Sum(k => 250 + Encoding.UTF8.GetByteCount(k.Kid ?? ""));
            _cache.Store(iss, keys, size, sent, expires, Now());
        }
        return keys.ToArray();
    }

    /// <summary>The well-known URL of an https issuer; <see cref="IssuerNotSupportedException"/> for any other iss.</summary>
    public static string MetadataUrl(string iss) => Metadata(iss).MetadataUrl;

    private static (Url Url, string MetadataUrl) Metadata(string iss)
    {
        // A DID is a valid iss for another resolver, so the text says which one to supply rather than call the iss wrong.
        if (iss != null && iss.StartsWith("did:", StringComparison.Ordinal))
            throw new IssuerNotSupportedException("issuermeta: iss is a DID; use DidResolver for a DID iss");
        if (iss == null || !Uris.Valid(iss)) throw new IssuerNotSupportedException("iss is not a URI");
        if (Url.Parse(iss) is not { IsHttps: true } url) throw new IssuerNotSupportedException("iss is not an https URL with a host and no userinfo");
        if (iss.IndexOfAny(['?', '#']) >= 0) throw new IssuerNotSupportedException("iss has a query or fragment");
        // Once percent-decoded, with every separator and parameter form a server may read.
        if (Uri.UnescapeDataString(url.Path).Split('/', '\\').Any(s => s.Split(';')[0] is "." or ".."))
            throw new IssuerNotSupportedException("the path of iss has a dot-segment");
        var rest = iss[(iss.IndexOf("://", StringComparison.Ordinal) + 3)..];
        var slash = rest.IndexOf('/');
        var (authority, path) = slash >= 0 ? (rest[..slash], rest[slash..]) : (rest, "");
        return (url, "https://" + authority + WellKnown + path.TrimEnd('/'));
    }

    private async Task<(IssuerPublicKey[] Keys, DateTimeOffset Expires)> FetchAsync(string iss, string metadataUrl, DateTimeOffset sent,
        CancellationToken cancellationToken)
    {
        var (body, fresh) = await RetrieveAsync("the issuer metadata", metadataUrl, ["application/json"], cancellationToken).ConfigureAwait(false);
        var expires = sent + fresh;
        var metadata = Object(body, "the issuer metadata");
        if (metadata.GetValueOrDefault("issuer") is not string issuer) throw new NoUsableKeyException("the issuer metadata has no string issuer");
        if (issuer != iss) throw new NoUsableKeyException("the issuer metadata names another issuer than the credential's iss");
        var hasJwks = metadata.TryGetValue("jwks", out var jwks);
        var hasUri = metadata.TryGetValue("jwks_uri", out var jwksUri);
        if (hasJwks == hasUri) throw new NoUsableKeyException("the issuer metadata must have exactly one of jwks and jwks_uri");
        Dictionary<string, object?> set;
        if (hasJwks)
        {
            set = jwks as Dictionary<string, object?> ?? throw new NoUsableKeyException("jwks is not a JSON object");
        }
        else
        {
            if (jwksUri is not string s || !Uris.Valid(s) || Url.Parse(s) is not { IsHttps: true })
                throw new NoUsableKeyException("jwks_uri is not an https URL with a host and no userinfo");
            var requested = Now();
            var (jwkBody, jwkFresh) = await RetrieveAsync("the JWK Set", s, ["application/jwk-set+json", "application/json"], cancellationToken)
                .ConfigureAwait(false);
            if (requested + jwkFresh < expires) expires = requested + jwkFresh;
            set = Object(jwkBody, "the JWK Set from jwks_uri");
        }
        return (SigningKeys(set), expires);
    }

    private async Task<(byte[] Body, TimeSpan Fresh)> RetrieveAsync(string what, string url, string[] mediaTypes, CancellationToken cancellationToken)
    {
        try
        {
            return await SafeHttp.GetAsync(_client, url, mediaTypes, _limits, cancellationToken).ConfigureAwait(false);
        }
        catch (FetchException e)
        {
            throw e.Wrap($"issuermeta: fetching {what}: ", e.NotFollowed
                ? ": the redirect leaves the origin of the URL requested for a target Config.Redirects does not allow; the issuer must serve it from that origin, or the verifier allows the target with RedirectTo"
                : "");
        }
    }

    private static Dictionary<string, object?> Object(byte[] body, string what)
    {
        try
        {
            return JoseJson.DecodeObject(body);
        }
        catch (JoseException e)
        {
            throw new NoUsableKeyException(what + " is not a JSON object: " + e.Message, e);
        }
    }

    private static IssuerPublicKey[] SigningKeys(Dictionary<string, object?> set)
    {
        if (set.GetValueOrDefault("keys") is not List<object?> elements) throw new NoUsableKeyException("the JWK Set has no keys array");
        var keys = new List<IssuerPublicKey>();
        foreach (var element in elements)
        {
            if (element is not Dictionary<string, object?> jwk) throw new NoUsableKeyException("the JWK Set holds an element that is not a JWK object");
            var kid = "";
            if (jwk.TryGetValue("kid", out var v))
            {
                if (v is not string s) continue;
                kid = s;
            }
            Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters key;
            try
            {
                key = Jwk.ToPublicKey(jwk);
            }
            catch (JoseException)
            {
                continue;
            }
            var alg = jwk["crv"] is EcKeys.P256 ? Jws.ES256 : Jws.ES256K;
            if (jwk.TryGetValue("use", out var use) && use is not "sig") continue;
            if (jwk.TryGetValue("alg", out var declared) && declared as string != alg) continue;
            if (jwk.TryGetValue("key_ops", out var ops) && !(ops is List<object?> list && list.Contains("verify"))) continue;
            keys.Add(new IssuerPublicKey(kid, key));
        }
        return keys.ToArray();
    }
}
