using Org.BouncyCastle.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Jose;

namespace Pila.CredentialSdk.DidComm.Credential.DigitalCredential;

/// <summary>What an issuer signs with; <paramref name="Kid"/> goes in the header when set.</summary>
public sealed record IssuerSigningKey(IJwsSigner Signer, AsymmetricKeyParameter PublicKey, string? Kid = null);

/// <summary>A published issuer key; <paramref name="Kid"/> may be empty. The curve decides the alg.</summary>
public sealed record IssuerPublicKey(string? Kid, AsymmetricKeyParameter? PublicKey);

/// <summary>
/// Maps an iss ("" when the credential has none; untrusted) to the issuer's keys. Throw
/// <see cref="IssuerNotSupportedException"/> for an issuer that is not yours, before any network call;
/// <see cref="NoUsableKeyException"/> when the issuer answered and the answer gives no key; a JoseException of class
/// InvalidArgument only for a programming mistake; anything else means "could not find out".
/// </summary>
public interface IIssuerKeyResolver
{
    Task<IReadOnlyList<IssuerPublicKey>> GetKeysAsync(string iss, CancellationToken cancellationToken = default);
}

public sealed class IssuerNotSupportedException : Exception
{
    public IssuerNotSupportedException(string message, Exception? inner = null) : base("issuerkey: issuer not supported: " + message, inner) { }
}

public sealed class NoUsableKeyException : Exception
{
    public NoUsableKeyException(string message, Exception? inner = null) : base("issuerkey: no usable key: " + message, inner) { }
}

public static class IssuerKeys
{
    /// <summary>
    /// The one key for a token header: by kid when the header has one, else the only key. Never tries keys in turn.
    /// Throws InvalidOperationException when there is no single such key.
    /// </summary>
    public static AsymmetricKeyParameter Select(IReadOnlyList<IssuerPublicKey>? keys, JwsHeader header)
    {
        if (keys is not { Count: > 0 }) throw new InvalidOperationException("issuerkey: the resolver returned no key for this issuer");
        AsymmetricKeyParameter? key;
        if (header.TryGetValue("kid", out var value))
        {
            if (value is not string { Length: > 0 } kid) throw new InvalidOperationException("issuerkey: header kid is not a non-empty string");
            var matches = keys.Where(k => k?.Kid == kid).ToList();
            if (matches.Count != 1)
                throw new InvalidOperationException($"issuerkey: {matches.Count} of the keys the resolver returned have the header kid, want 1");
            key = matches[0].PublicKey;
        }
        else
        {
            if (keys.Count != 1) throw new InvalidOperationException($"issuerkey: no header kid and {keys.Count} keys, want 1");
            key = keys[0]?.PublicKey;
        }
        return key ?? throw new InvalidOperationException("issuerkey: the selected key is nil");
    }

    /// <summary>Asks in order; only <see cref="IssuerNotSupportedException"/> moves on (Go issuerkey.Multi).</summary>
    public static IIssuerKeyResolver Chain(params IIssuerKeyResolver[] resolvers)
    {
        if (resolvers is not { Length: > 0 } || resolvers.Any(r => r == null))
            throw Errors.Invalid("issuerkey: Chain needs at least one resolver and no null one");
        return new Chained((IIssuerKeyResolver[])resolvers.Clone());
    }

    private sealed class Chained(IIssuerKeyResolver[] resolvers) : IIssuerKeyResolver
    {
        public async Task<IReadOnlyList<IssuerPublicKey>> GetKeysAsync(string iss, CancellationToken cancellationToken = default)
        {
            foreach (var r in resolvers)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    return await r.GetKeysAsync(iss, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception e) when (Errors.Find<IssuerNotSupportedException>(e) != null)
                {
                }
            }
            throw new IssuerNotSupportedException("no resolver accepts this issuer");
        }
    }
}
