using Pila.CredentialSdk.DidComm.Credential.Jose;

namespace Pila.CredentialSdk.DidComm.Credential.DigitalCredential;

public static class TypeMetadataResolvers
{
    /// <summary>Preloaded documents, keyed by their vct.</summary>
    public static ITypeMetadataResolver Static(params byte[][] documents)
    {
        if (documents is not { Length: > 0 }) throw Errors.Invalid("typemeta: Static needs at least one document");
        var byVct = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        for (var i = 0; i < documents.Length; i++)
        {
            string? vct;
            try
            {
                vct = documents[i] == null ? null : JoseJson.DecodeStringMember(documents[i], "vct");
            }
            catch (JoseException)
            {
                vct = null;
            }
            if (string.IsNullOrEmpty(vct)) throw Errors.Invalid($"typemeta: Static document {i} is not a JSON object with a non-empty string vct");
            if (!byVct.TryAdd(vct, (byte[])documents[i].Clone())) throw Errors.Invalid($"typemeta: Static document {i} has the vct of an earlier one");
        }
        return new Preloaded(byVct);
    }

    /// <summary>Asks in order; only NotFound moves on.</summary>
    public static ITypeMetadataResolver Chain(params ITypeMetadataResolver[] resolvers)
    {
        if (resolvers is not { Length: > 0 } || resolvers.Any(r => r == null))
            throw Errors.Invalid("typemeta: Chain needs at least one resolver and no null one");
        return new Chained((ITypeMetadataResolver[])resolvers.Clone());
    }

    private sealed class Preloaded(Dictionary<string, byte[]> documents) : ITypeMetadataResolver
    {
        public Task<byte[]> GetMetadataAsync(TypeMetadataRef reference, CancellationToken cancellationToken = default) =>
            documents.TryGetValue(reference.Vct, out var d)
                ? Task.FromResult((byte[])d.Clone())
                : Task.FromException<byte[]>(new TypeMetadataException(TypeMetadataError.NotFound, "no preloaded document for the vct"));
    }

    private sealed class Chained(ITypeMetadataResolver[] resolvers) : ITypeMetadataResolver
    {
        public async Task<byte[]> GetMetadataAsync(TypeMetadataRef reference, CancellationToken cancellationToken = default)
        {
            foreach (var r in resolvers)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    return await r.GetMetadataAsync(reference, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception e) when (Errors.Find<TypeMetadataException>(e)?.Kind == TypeMetadataError.NotFound)
                {
                }
            }
            throw new TypeMetadataException(TypeMetadataError.NotFound, "no resolver has a document for the vct");
        }
    }
}

public sealed record HttpTypeMetadataResolverOptions
{
    /// <summary>Empty or null trusts every https publisher.</summary>
    public IReadOnlyList<string>? TrustedPublisherOrigins { get; init; }
    public RedirectPolicy Redirects { get; init; } = RedirectPolicy.SameOrigin;
    /// <summary>Null means the safe client; a client given here is trusted code and must not follow redirects.</summary>
    public HttpClient? HttpClient { get; init; }
    public bool DisableCache { get; init; }
}

/// <summary>
/// Retrieves Type Metadata from the https URL the vct is (draft-ietf-oauth-sd-jwt-vc-19 §5.3.1). A vct that is not
/// such a URL, an untrusted origin and a 404 are NotFound; other failures are <see cref="FetchException"/>.
/// </summary>
public sealed class HttpTypeMetadataResolver : ITypeMetadataResolver
{
    private const int MaxCacheBytes = 4 << 20;

    private readonly OriginList _trusted;
    private readonly FetchLimits _limits;
    private readonly HttpClient _client;
    private readonly bool _noCache;
    private readonly FreshCache<(string Vct, string Integrity), byte[]> _cache;

    internal Func<DateTimeOffset> Now { get; set; } = () => DateTimeOffset.UtcNow;

    public HttpTypeMetadataResolver(HttpTypeMetadataResolverOptions? options = null) : this(options, MaxCacheBytes) { }

    internal HttpTypeMetadataResolver(HttpTypeMetadataResolverOptions? options, int cacheBytes)
    {
        options ??= new HttpTypeMetadataResolverOptions();
        _trusted = OriginList.Parse(options.TrustedPublisherOrigins, "typemeta: TrustedPublisherOrigins");
        var follow = (options.Redirects ?? RedirectPolicy.SameOrigin).Rule("typemeta: Redirects");
        _limits = new FetchLimits(ReadDocument.MaxBytes) { Follow = follow };
        _client = options.HttpClient ?? SafeHttp.DefaultClient;
        _noCache = options.DisableCache;
        _cache = new FreshCache<(string, string), byte[]>(cacheBytes);
    }

    public async Task<byte[]> GetMetadataAsync(TypeMetadataRef reference, CancellationToken cancellationToken = default)
    {
        var vct = reference.Vct;
        if (!Uris.Valid(vct) || Url.Parse(vct) is not { IsHttps: true } url || vct.Contains('#'))
            throw NotFound("vct is not an https URL with a host, without userinfo or fragment");
        if (!_trusted.Covers(url)) throw NotFound("the origin of vct is not in TrustedPublisherOrigins");
        var key = (vct, reference.Integrity ?? "");
        var sent = Now();
        if (_cache.TryGet(key, sent, out var cached, out _)) return (byte[])cached.Clone();
        byte[] document;
        TimeSpan fresh;
        try
        {
            (document, fresh) = await SafeHttp.GetAsync(_client, vct, ["application/json"], _limits, cancellationToken).ConfigureAwait(false);
        }
        catch (FetchException e) when (e.StatusCode == 404)
        {
            throw NotFound("the publisher answered 404");
        }
        catch (FetchException e)
        {
            throw e.Wrap("typemeta: fetching the Type Metadata: ", e.NotFollowed
                ? ": the redirect leaves the origin of the URL requested for a target Config.Redirects does not allow; the publisher must serve it from that origin, or the verifier allows the target with RedirectTo"
                : "");
        }
        // A document that matches its integrity never changes; one that fails it is not cached.
        var pinned = key.Item2 != "";
        if (!_noCache && (!pinned || Sri.Check(document, key.Item2) == null))
        {
            _cache.Store(key, (byte[])document.Clone(), 200 + vct.Length + key.Item2.Length + document.Length, sent,
                pinned ? null : sent + fresh, Now());
        }
        return document;
    }

    private static TypeMetadataException NotFound(string message) => new(TypeMetadataError.NotFound, message);
}
