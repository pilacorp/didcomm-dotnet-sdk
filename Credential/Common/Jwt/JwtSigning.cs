using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.Signers;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using U = Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Jwt;

// Port of Go credential/common/jwt signer.go and signing_key.go, plus internal/jwtutil.

public static class JwtSigner
{
    /// <summary>Signs SHA-256(signingString) and returns the base64url signature. No length or key check.</summary>
    public static string SignString(string signingString, ISignerProvider signer)
    {
        ArgumentNullException.ThrowIfNull(signer);
        var signature = signer.Sign(Canonicalizer.ComputeDigest(Encoding.UTF8.GetBytes(signingString)));
        return U.Base64UrlEncode(TrimRecoveryByte(signature));
    }

    /// <summary>Drops go-ethereum's trailing recovery id: a JWS carries r||s only.</summary>
    internal static byte[] TrimRecoveryByte(byte[] signature) => signature.Length == 65 ? signature[..64] : signature;
}

/// <summary>
/// The verification method a JWT is issued under. <c>new SigningKey()</c> stands for a token that was parsed
/// rather than built: <see cref="Accept"/> then checks only the signature shape.
/// </summary>
public sealed class SigningKey
{
    public string Id { get; init; } = "";
    public string Alg { get; init; } = "";
    public ECPublicKeyParameters? PublicKey { get; init; }

    /// <summary>The pinned method, else the default one for <paramref name="purpose"/>; alg follows its key.</summary>
    public static SigningKey Resolve(string did, string purpose, string pinnedKid, IDidDocumentResolver? resolver)
    {
        var vm = ResolveSigningVm.Resolve(did, purpose, pinnedKid, resolver).Vm;
        var kind = VerificationMethodKeyKindExtensions.FromEntry(vm);
        if (kind == VerificationMethodKeyKind.Unknown)
        {
            throw new InvalidOperationException($"verification method \"{vm.Id}\" has an unrecognized key type");
        }
        return new SigningKey
        {
            Id = vm.Id,
            Alg = JwtVerifier.AlgForKeyKind(kind),
            PublicKey = VerificationMethodMaterial.EcPublicKeyForKind(vm, kind)
        };
    }

    /// <summary>Checks a raw signature over <paramref name="signingInput"/> and returns it base64url encoded.</summary>
    public string Accept(string signingInput, byte[] signature)
    {
        signature = JwtSigner.TrimRecoveryByte(signature);
        if (signature.Length != 64)
        {
            throw new InvalidOperationException(
                "signature must be 64-byte r||s (65 with a trailing recovery id is trimmed), " +
                $"got {signature.Length} bytes: the signer returned another format, not a JWS signature");
        }
        if (PublicKey != null && !JwtVerifier.VerifyEcdsa(signingInput, signature, PublicKey))
        {
            throw new InvalidOperationException(
                $"the signature does not verify against verification method \"{Id}\": it was made by another key " +
                "or over data other than the signing input; to sign with another key, pass " +
                "WithVerificationMethodKey to the JWT credential or presentation constructor");
        }
        return U.Base64UrlEncode(signature);
    }
}

/// <summary>NumericDate claims (RFC 7519 §4.1), read as the Go SDK reads them.</summary>
public static class JwtClaims
{
    /// <summary>Null when absent or JSON null; throws when not a number or not positive.</summary>
    public static long? NumericClaim(JsonElement payload, string name)
    {
        if (!payload.TryGetProperty(name, out var raw) || raw.ValueKind == JsonValueKind.Null)
        {
            return null;
        }
        if (raw.ValueKind != JsonValueKind.Number)
        {
            throw new InvalidOperationException($"invalid {name} type: {raw.ValueKind}");
        }
        // Truncated to whole seconds; capped at the last instant DateTimeOffset holds (year 9999).
        // Past int64, Go's conversion breaks the claim and the token is refused.
        var number = Math.Truncate(raw.GetDouble());
        var seconds = number < long.MaxValue ? (long)Math.Min(number, DateTimeOffset.MaxValue.ToUnixTimeSeconds()) : 0;
        return seconds > 0 ? seconds : throw new InvalidOperationException($"invalid {name} value: {raw.GetRawText()}");
    }

    /// <summary>Refuses a payload before nbf, or on or after exp, with <paramref name="leeway"/> for clock skew.</summary>
    public static void CheckTimeClaims(JsonElement payload, TimeSpan leeway = default, DateTimeOffset? now = null)
    {
        var at = now ?? DateTimeOffset.UtcNow;
        if (NumericClaim(payload, "nbf") is { } nbf && (at - DateTimeOffset.FromUnixTimeSeconds(nbf)) < -leeway)
        {
            throw new InvalidOperationException(
                $"signature is not valid before {Rfc3339.FormatUtcSeconds(DateTimeOffset.FromUnixTimeSeconds(nbf))} (nbf)");
        }
        if (NumericClaim(payload, "exp") is { } exp && (at - DateTimeOffset.FromUnixTimeSeconds(exp)) >= leeway)
        {
            throw new InvalidOperationException(
                $"signature expired at {Rfc3339.FormatUtcSeconds(DateTimeOffset.FromUnixTimeSeconds(exp))} (exp)");
        }
    }
}
