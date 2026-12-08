using Org.BouncyCastle.Crypto;

namespace Pila.CredentialSdk.DidComm.Credential.Jose;

/// <summary>Claims of a new Key Binding JWT; all but <see cref="Extra"/> are required.</summary>
public sealed record KbClaims
{
    public string Audience { get; init; } = "";
    public string Nonce { get; init; } = "";
    /// <summary>iat, written in whole seconds.</summary>
    public DateTimeOffset IssuedAt { get; init; }
    public string SdHash { get; init; } = "";
    /// <summary>Other claims, such as transaction_data_hashes; must not hold iat, aud, nonce or sd_hash.</summary>
    public IDictionary<string, object?>? Extra { get; init; }
}

/// <summary>What a Key Binding JWT is checked against. MaxAge and ClockSkew are used exactly as given.</summary>
public sealed record KbVerifyParams
{
    public string Audience { get; init; } = "";
    public string Nonce { get; init; } = "";
    /// <summary><see cref="KeyBinding.SdHash"/> of the SD-JWT as received, up to and including the last ~.</summary>
    public string SdHash { get; init; } = "";
    /// <summary>Time of the check; default means now.</summary>
    public DateTimeOffset Now { get; init; }
    /// <summary>How old iat may be; required, positive.</summary>
    public TimeSpan MaxAge { get; init; }
    public TimeSpan ClockSkew { get; init; }
    /// <summary>Null or empty means ES256 and ES256K.</summary>
    public IReadOnlyCollection<string>? AllowedAlgs { get; init; }
}

/// <summary>Key Binding JWT of RFC 9901, as Go's jose/sdjwt.</summary>
public static class KeyBinding
{
    private const string TypKb = "kb+jwt";

    /// <summary>sd_hash of "&lt;jwt&gt;~&lt;d1&gt;~…~", exactly the disclosures presented, with the trailing ~.</summary>
    public static string SdHash(string sdJwt) => SelectiveDisclosure.DigestOf(sdJwt);

    /// <summary>Signs a Key Binding JWT with the key the SD-JWT binds (cnf).</summary>
    public static async Task<string> CreateAsync(IJwsSigner signer, AsymmetricKeyParameter holder, KbClaims claims, CancellationToken cancellationToken = default)
    {
        if (signer == null || holder == null) throw Invalid("a signer and the holder key are required");
        if (claims == null || string.IsNullOrEmpty(claims.Audience) || string.IsNullOrEmpty(claims.Nonce)
            || string.IsNullOrEmpty(claims.SdHash) || claims.IssuedAt == default)
            throw Invalid("KbClaims needs Audience, Nonce, IssuedAt and SdHash");
        foreach (var name in new[] { "iat", "aud", "nonce", "sd_hash" })
        {
            if (claims.Extra?.ContainsKey(name) == true) throw Invalid($"KbClaims.Extra holds {name}");
        }
        var payload = SelectiveDisclosure.CopyClaims(claims.Extra);
        payload["iat"] = claims.IssuedAt.ToUnixTimeSeconds();
        payload["aud"] = claims.Audience;
        payload["nonce"] = claims.Nonce;
        payload["sd_hash"] = claims.SdHash;
        var header = new Dictionary<string, object?> { ["typ"] = TypKb };
        return await Jws.SignAsync(signer, holder, header, JoseJson.Encode(payload), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Verifies a Key Binding JWT and returns all its claims. The caller's inputs and the holder key are
    /// checked before the token is read. Nonce single use is the caller's job.
    /// </summary>
    public static Dictionary<string, object?> Verify(string kbJwt, AsymmetricKeyParameter holder, KbVerifyParams parameters)
    {
        if (holder == null) throw Invalid("the holder key is required");
        if (parameters == null || string.IsNullOrEmpty(parameters.Audience) || string.IsNullOrEmpty(parameters.Nonce)
            || string.IsNullOrEmpty(parameters.SdHash))
            throw Invalid("KbVerifyParams needs Audience, Nonce and SdHash");
        var (maxAge, skew) = (parameters.MaxAge, parameters.ClockSkew);
        if (maxAge <= TimeSpan.Zero || skew < TimeSpan.Zero) throw Invalid("KbVerifyParams needs a positive MaxAge and a ClockSkew that is not negative");
        EcKeys.Check(holder);
        var now = parameters.Now == default ? DateTimeOffset.UtcNow : parameters.Now;

        Dictionary<string, object?> claims;
        try
        {
            var (header, raw) = Jws.Verify(kbJwt, holder, parameters.AllowedAlgs);
            if (!header.TypIs(TypKb)) throw Bad("typ is not " + TypKb);
            claims = JoseJson.DecodeObject(raw);

            var iat = Jwt.DateClaim(claims, "iat") ?? throw Bad("iat is missing");
            // [now - MaxAge - skew, now + skew], both ends included, with no overflowing sum.
            var age = now - iat;
            if (age > maxAge && age - maxAge > skew || iat - now > skew) throw Bad("iat is outside the accepted window");

            // aud must be one string: an array would let every verifier listed accept the KB-JWT.
            StringClaim(claims, "aud", parameters.Audience, JoseError.KbAudience);
            StringClaim(claims, "nonce", parameters.Nonce, JoseError.KbNonce);
            StringClaim(claims, "sd_hash", parameters.SdHash, JoseError.KbSdHash);
            Jwt.CheckExpNbf(claims, now, skew);
        }
        catch (JoseException e) when (e.Code is not (JoseError.UnsupportedAlg or JoseError.KbInvalid
            or JoseError.KbAudience or JoseError.KbNonce or JoseError.KbSdHash))
        {
            throw new JoseException(JoseError.KbInvalid, e.Message, e);
        }
        return claims;
    }

    private static void StringClaim(Dictionary<string, object?> claims, string name, string want, JoseError mismatch)
    {
        if (!claims.TryGetValue(name, out var v)) throw Bad(name + " is missing");
        if (v is not string s) throw Bad(name + " is not a string");
        if (!string.Equals(s, want, StringComparison.Ordinal)) throw new JoseException(mismatch, name + " differs from the expected value");
    }

    private static JoseException Bad(string message) => new(JoseError.KbInvalid, message);

    private static JoseException Invalid(string message) => new(JoseError.InvalidArgument, message);
}
