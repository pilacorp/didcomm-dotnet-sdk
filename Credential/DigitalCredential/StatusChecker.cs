using System.Globalization;
using System.Text;
using Org.BouncyCastle.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Jose;

namespace Pila.CredentialSdk.DidComm.Credential.DigitalCredential;

public sealed record StatusCheckerOptions
{
    /// <summary>The resolver used for credentials: a Status List Token is verified with the issuer's key. Required.</summary>
    public IIssuerKeyResolver Issuers { get; init; } = null!;
    /// <summary>Null means the safe client; a client given here is trusted code and must not follow redirects.</summary>
    public HttpClient? HttpClient { get; init; }
    public bool InsecureHttp { get; init; }
    /// <summary>Zero means 60 seconds.</summary>
    public TimeSpan ClockSkew { get; init; }
    /// <summary>How old a token's iat may be; zero means no limit.</summary>
    public TimeSpan MaxAge { get; init; }
    /// <summary>For the Status List Token only; null or empty means ES256 and ES256K.</summary>
    public IReadOnlyCollection<string>? AllowedAlgs { get; init; }
}

/// <summary>
/// Fetches, verifies and caches Status List Tokens (draft-ietf-oauth-status-list-21 §8). Redirects to any origin are
/// followed and Content-Type is not judged, as in Go. Thread-safe.
/// </summary>
public sealed class StatusChecker : IStatusChecker
{
    private const int MaxCacheBytes = 32 << 20;
    private static readonly TimeSpan MaxCacheLifetime = TimeSpan.FromHours(24);

    private readonly IIssuerKeyResolver _issuers;
    private readonly HttpClient _client;
    private readonly FetchLimits _limits;
    private readonly TimeSpan _skew;
    private readonly TimeSpan _maxAge;
    private readonly string[]? _algs;
    private readonly FreshCache<(string Iss, string Uri), StatusList> _cache;
    /// <summary>Decoding a list costs up to 16 MiB each. Internal so tests can hold the slots.</summary>
    internal SemaphoreSlim Decodes { get; } = new(4);

    internal Func<DateTimeOffset> Now { get; set; } = () => DateTimeOffset.UtcNow;

    public StatusChecker(StatusCheckerOptions options) : this(options, MaxCacheBytes) { }

    internal StatusChecker(StatusCheckerOptions options, int cacheBytes)
    {
        if (options?.Issuers == null) throw Errors.Invalid("statuslist: Issuers is required");
        if (options.ClockSkew < TimeSpan.Zero) throw Errors.Invalid("statuslist: ClockSkew is negative");
        if (options.MaxAge < TimeSpan.Zero) throw Errors.Invalid("statuslist: MaxAge is negative");
        _algs = options.AllowedAlgs?.ToArray();
        if (_algs?.FirstOrDefault(a => a is not (Jws.ES256 or Jws.ES256K)) is { } alg)
            throw Errors.Invalid("statuslist: AllowedAlgs", new JoseException(JoseError.UnsupportedAlg, JoseException.Quote(alg)));
        _issuers = options.Issuers;
        _client = options.HttpClient ?? SafeHttp.DefaultClient;
        _limits = new FetchLimits(1 << 20) { AllowHttp = options.InsecureHttp, AnyContentType = true };
        _skew = options.ClockSkew == TimeSpan.Zero ? TimeSpan.FromMinutes(1) : options.ClockSkew;
        _maxAge = options.MaxAge;
        _cache = new FreshCache<(string, string), StatusList>(cacheBytes);
    }

    public async Task<byte> GetStatusAsync(StatusRef reference, string iss, CancellationToken cancellationToken = default)
    {
        if (reference == null) throw Errors.Invalid("statuslist: nil reference");
        reference.Validate();
        if (!_limits.Allows(Url.Parse(reference.Uri)))
            throw new StatusListException(StatusListError.UriNotSupported,
                $"the Checker fetches only {(_limits.AllowHttp ? "https or http" : "https")} URLs with a host and no userinfo");
        var key = (iss ?? "", reference.Uri);
        var fromCache = _cache.TryGet(key, Now(), out var list, out _);
        if (!fromCache) list = await LoadAsync(key, reference.Index, cancellationToken).ConfigureAwait(false);
        // The list may have grown since it was cached.
        if (fromCache && reference.Index >= list.Entries()) list = await LoadAsync(key, reference.Index, cancellationToken).ConfigureAwait(false);
        if (reference.Index >= list.Entries())
            throw new StatusListException(StatusListError.IndexOutOfBounds, $"index {reference.Index} is outside the list of {list.Entries()} entries");
        return (byte)list.Get((int)reference.Index);
    }

    private sealed record ListClaims(string Lst, int Bits, DateTimeOffset Iat, TimeSpan Ttl, DateTimeOffset? Exp);

    private async Task<StatusList> LoadAsync((string Iss, string Uri) key, long index, CancellationToken cancellationToken)
    {
        var fetched = Now();
        byte[] body;
        try
        {
            (body, _) = await SafeHttp.GetAsync(_client, key.Uri, ["application/statuslist+jwt"], _limits, cancellationToken).ConfigureAwait(false);
        }
        catch (FetchException e)
        {
            throw e.Wrap("statuslist: ");
        }
        var token = Encoding.UTF8.GetString(body);
        var header = Jws.UnverifiedHeader(token);
        if (!header.TypIs("statuslist+jwt")) throw new StatusListException(StatusListError.TokenType, "token typ is not statuslist+jwt");
        var keys = await _issuers.GetKeysAsync(key.Iss, cancellationToken).ConfigureAwait(false);
        AsymmetricKeyParameter publicKey = IssuerKeys.Select(keys, header);
        byte[] payload;
        try
        {
            payload = Jws.Verify(token, publicKey, _algs).Payload;
        }
        catch (JoseException e) when (e.Code is JoseError.UnsupportedKey or JoseError.BadKey)
        {
            throw Errors.Invalid("statuslist: Issuers returned a key that cannot verify: " + e.Message, e);
        }
        var claims = JoseJson.DecodeObject(payload);
        var tc = CheckClaims(claims, key.Iss, key.Uri, Now());
        CheckAge(tc.Iat, Now());

        await Decodes.WaitAsync(cancellationToken).ConfigureAwait(false);
        StatusList list;
        try
        {
            // A newer list may have been stored while this one was on its way.
            if (_cache.TryGet(key, Now(), out var cached, out var iat) && index < cached.Entries() && iat >= tc.Iat) return cached;
            list = StatusList.Decode(tc.Lst, tc.Bits);
        }
        finally
        {
            Decodes.Release();
        }
        var now = Now();
        Jwt.CheckExpNbf(claims, now, _skew);
        CheckAge(tc.Iat, now);

        if (tc.Ttl > TimeSpan.Zero)
        {
            var expires = Add(fetched, tc.Ttl);
            if (tc.Exp is { } exp && exp < expires) expires = exp;
            if (_maxAge > TimeSpan.Zero && Add(Add(tc.Iat, _maxAge), _skew) is var aged && aged < expires) expires = aged;
            _cache.Store(key, list, 256 + list.Size + key.Iss.Length + key.Uri.Length, tc.Iat, expires, Now());
        }
        return list;
    }

    private static DateTimeOffset Add(DateTimeOffset time, TimeSpan span) =>
        span > DateTimeOffset.MaxValue - time ? DateTimeOffset.MaxValue : time + span;

    private void CheckAge(DateTimeOffset iat, DateTimeOffset now)
    {
        var age = now - iat;
        if (_maxAge > TimeSpan.Zero && age > _maxAge && age - _maxAge > _skew)
            throw new StatusListException(StatusListError.TooOld, "token is older than MaxAge");
    }

    private ListClaims CheckClaims(Dictionary<string, object?> claims, string iss, string uri, DateTimeOffset now)
    {
        if (claims.GetValueOrDefault("sub") as string != uri)
            throw new StatusListException(StatusListError.SubjectMismatch, "token sub is not the uri of the Referenced Token");
        if (claims.TryGetValue("iss", out var issuer) && issuer as string != iss)
            throw new StatusListException(StatusListError.IssuerMismatch, "token iss is not the issuer of the Referenced Token");
        var iat = Jwt.DateClaim(claims, "iat") ?? throw Errors.Malformed("statuslist: token has no iat");
        if (iat - now > _skew) throw new StatusListException(StatusListError.IssuedInFuture, "token iat is in the future");
        Jwt.CheckExpNbf(claims, now, _skew);
        var exp = Jwt.DateClaim(claims, "exp");
        Jwt.CheckAud(claims, "");
        var ttl = TimeSpan.Zero;
        if (claims.TryGetValue("ttl", out var t))
        {
            if (t is not JsonNumber n || !double.TryParse(n.Value, NumberStyles.Float, CultureInfo.InvariantCulture, out var seconds)
                || !double.IsFinite(seconds) || seconds <= 0)
                throw Errors.Malformed("statuslist: token ttl is not a positive number");
            ttl = seconds < MaxCacheLifetime.TotalSeconds ? TimeSpan.FromTicks((long)(seconds * TimeSpan.TicksPerSecond)) : MaxCacheLifetime;
        }
        if (claims.GetValueOrDefault("status_list") is not Dictionary<string, object?> statusList)
            throw Errors.Malformed("statuslist: token status_list is not an object");
        if (!JsonInt.TryNonNegative((statusList.GetValueOrDefault("bits") as JsonNumber)?.Value ?? "", out var bits, out _))
            throw Errors.Malformed("statuslist: token status_list bits is not 1, 2, 4 or 8");
        var lst = statusList.GetValueOrDefault("lst") as string ?? throw Errors.Malformed("statuslist: token status_list lst is not a string");
        return new ListClaims(lst, (int)Math.Min(bits, int.MaxValue), iat, ttl, exp);
    }
}
