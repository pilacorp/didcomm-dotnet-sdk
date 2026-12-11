using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;

namespace Pila.CredentialSdk.DidComm.Credential.Jose;

/// <summary>Computes JWS signatures with a private key it keeps to itself (memory, KMS, HSM).</summary>
public interface IJwsSigner
{
    /// <summary>"ES256" or "ES256K".</summary>
    string Alg { get; }

    /// <summary>64-byte r||s over SHA-256 of <paramref name="signingInput"/>.</summary>
    Task<byte[]> SignAsync(byte[] signingInput, CancellationToken cancellationToken = default);
}

/// <summary>The built-in signers.</summary>
public static class JwsSigner
{
    /// <summary>Signs with a key held in memory; see <see cref="EcKeys.PrivateKey"/>.</summary>
    public static IJwsSigner PrivateKey(AsymmetricKeyParameter? privateKey)
    {
        if (privateKey == null) throw new JoseException(JoseError.BadKey, "private key: nil key");
        if (privateKey is not ECPrivateKeyParameters ec)
            throw new JoseException(JoseError.UnsupportedKey, "key type " + privateKey.GetType().Name + "; the SDK supports EC private keys on P-256 or secp256k1");
        var curve = EcKeys.CurveOf(ec.Parameters);
        var key = EcKeys.PrivateKey(curve, ec.D.ToByteArrayUnsigned());
        return new Delegated(EcKeys.AlgOf(curve), (input, _) => Task.FromResult(EcKeys.Sign(key, SHA256.HashData(input))));
    }

    /// <summary>For a key store that signs a digest: <paramref name="sign"/> gets SHA-256 and must answer r||s.</summary>
    public static IJwsSigner Digest(string alg, Func<byte[], CancellationToken, Task<byte[]>> sign)
    {
        if (!Jws.IsSupported(alg)) throw new JoseException(JoseError.UnsupportedAlg, JoseException.Quote(alg ?? "") + "; " + Jws.Supported);
        if (sign == null) throw new JoseException(JoseError.InvalidArgument, "nil sign function");
        return new Delegated(alg, (input, ct) => sign(SHA256.HashData(input), ct));
    }

    private sealed class Delegated(string alg, Func<byte[], CancellationToken, Task<byte[]>> sign) : IJwsSigner
    {
        public string Alg => alg;
        public Task<byte[]> SignAsync(byte[] signingInput, CancellationToken cancellationToken = default) => sign(signingInput, cancellationToken);
    }
}

/// <summary>A decoded JOSE header. Everything read from it is untrusted until <see cref="Jws.Verify"/> succeeds.</summary>
public sealed class JwsHeader : Dictionary<string, object?>
{
    public JwsHeader()
    {
    }

    public JwsHeader(IDictionary<string, object?> members) : base(members)
    {
    }

    public string Alg => Text("alg");
    public string Typ => Text("typ");
    public string Kid => Text("kid");

    /// <summary>
    /// Explicit typing: ASCII case ignored, "application/" assumed without '/', false for an empty
    /// value or one with parameters.
    /// </summary>
    public bool TypIs(string mediaType)
    {
        var typ = Full(Typ);
        var want = Full(mediaType);
        if (typ == null || want == null || typ.Length != want.Length) return false;
        for (var i = 0; i < typ.Length; i++)
        {
            if (Lower(typ[i]) != Lower(want[i])) return false;
        }
        return true;

        static string? Full(string v) => string.IsNullOrEmpty(v) || v.Contains(';') ? null : v.Contains('/') ? v : "application/" + v;
        static char Lower(char c) => c is >= 'A' and <= 'Z' ? (char)(c + 32) : c;
    }

    private string Text(string name) => TryGetValue(name, out var v) && v is string s ? s : "";
}

/// <summary>Compact JWS with ES256 and ES256K, as Go's jose/jws.</summary>
public static class Jws
{
    public const string ES256 = "ES256";
    public const string ES256K = "ES256K";

    private const int MaxHeaderBytes = 64 << 10;
    private const int MaxHeaderSegment = (4 * MaxHeaderBytes + 2) / 3;
    internal const string Supported = "the SDK supports ES256 and ES256K";

    internal static bool IsSupported(string? alg) => alg is ES256 or ES256K;

    /// <summary>
    /// Signs <paramref name="payload"/> as given. Every check of key, signer and header happens before
    /// the signer is called, and the token is verified with <paramref name="publicKey"/> before it is returned.
    /// </summary>
    public static async Task<string> SignAsync(
        IJwsSigner signer,
        AsymmetricKeyParameter publicKey,
        IDictionary<string, object?>? header,
        byte[]? payload,
        CancellationToken cancellationToken = default)
    {
        var curve = EcKeys.Check(publicKey).Curve;
        if (signer == null) throw Invalid("nil signer");
        var alg = signer.Alg;
        if (!IsSupported(alg)) throw new JoseException(JoseError.UnsupportedAlg, "signer alg " + JoseException.Quote(alg ?? "") + "; " + Supported);
        if (alg != EcKeys.AlgOf(curve))
            throw new JoseException(JoseError.AlgKeyMismatch, $"signer alg {alg}, key on {curve} needs {EcKeys.AlgOf(curve)}");
        var copy = header == null ? new Dictionary<string, object?>() : new Dictionary<string, object?>(header);
        if (copy.TryGetValue("alg", out var given) && !(given is string s && s == alg))
            throw Invalid($"header alg differs from {alg}, the alg of the signer");
        CheckExtensions(copy);
        copy["alg"] = alg;

        var headerJson = JoseJson.Encode(copy);
        if (headerJson.Length > MaxHeaderBytes) throw Invalid($"header is {headerJson.Length} bytes; Verify reads at most {MaxHeaderBytes}");
        try
        {
            JoseJson.DecodeObject(headerJson);
        }
        catch (JoseException e)
        {
            throw Invalid("header: " + e.Message);
        }

        var signingInput = JoseJson.EncodeSegment(headerJson) + "." + JoseJson.EncodeSegment(payload ?? Array.Empty<byte>());
        byte[] signature;
        try
        {
            signature = await signer.SignAsync(Encoding.ASCII.GetBytes(signingInput), cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            throw new JoseException(JoseError.SignerFailed, e.Message, e);
        }
        var token = signingInput + "." + JoseJson.EncodeSegment(signature ?? Array.Empty<byte>());
        try
        {
            Verify(token, publicKey, new[] { alg });
        }
        catch (JoseException e)
        {
            // No inner exception: the signer's fault must not also read as BadSignature.
            throw new JoseException(JoseError.SelfCheck, "the token does not verify with the signer's key: " + e.Message);
        }
        return token;
    }

    /// <summary>
    /// Verifies with a key the caller chose (never one from the header) and returns the header and the
    /// original payload bytes. A null or empty allow list means ES256 and ES256K.
    /// </summary>
    public static (JwsHeader Header, byte[] Payload) Verify(string compact, AsymmetricKeyParameter key, IReadOnlyCollection<string>? allowed = null)
    {
        foreach (var a in allowed ?? Array.Empty<string>())
        {
            if (!IsSupported(a)) throw new JoseException(JoseError.UnsupportedAlg, "allowed algs list " + JoseException.Quote(a ?? "") + "; " + Supported);
        }
        var (header, payload, signature, signingInput) = Parse(compact);
        var alg = header.Alg;
        if (!IsSupported(alg)) throw new JoseException(JoseError.AlgNotAllowed, JoseException.Quote(alg) + "; " + Supported);
        if (allowed is { Count: > 0 } && !allowed.Contains(alg))
            throw new JoseException(JoseError.AlgNotAllowed, JoseException.Quote(alg) + " is not in the allowed list");
        var (curve, publicKey) = EcKeys.Check(key);
        if (EcKeys.AlgOf(curve) != alg) throw new JoseException(JoseError.AlgKeyMismatch, $"header alg {alg}, key on {curve}");
        if (signature.Length != 64) throw new JoseException(JoseError.BadSignature, $"signature is {signature.Length} bytes, want 64-byte r||s");
        if (!EcKeys.Verify(publicKey, SHA256.HashData(Encoding.ASCII.GetBytes(signingInput)), signature))
            throw new JoseException(JoseError.BadSignature, "signature does not verify");
        return (header, payload);
    }

    /// <summary>The header without checking the signature (to choose a key). Untrusted.</summary>
    public static JwsHeader UnverifiedHeader(string compact) => Parse(compact).Header;

    /// <summary>The payload without checking the signature. Untrusted.</summary>
    public static byte[] UnverifiedPayload(string compact) => Parse(compact).Payload;

    private static (JwsHeader Header, byte[] Payload, byte[] Signature, string SigningInput) Parse(string compact)
    {
        // At most four pieces, so a string of dots is cheap.
        var parts = (compact ?? "").Split('.', 4);
        if (parts.Length != 3) throw Malformed("a compact JWS has three parts");
        if (parts[0].Length > MaxHeaderSegment) throw Malformed($"header is over {MaxHeaderBytes} bytes");
        var headerJson = JoseJson.DecodeSegment(parts[0]);
        var payload = JoseJson.DecodeSegment(parts[1]);
        var signature = JoseJson.DecodeSegment(parts[2]);
        var header = new JwsHeader(JoseJson.DecodeObject(headerJson));
        if (!header.TryGetValue("alg", out var alg) || alg is not string) throw Malformed("header alg must be a string");
        CheckExtensions(header);
        return (header, payload, signature, compact![..(parts[0].Length + 1 + parts[1].Length)]);
    }

    private static void CheckExtensions(Dictionary<string, object?> header)
    {
        foreach (var name in new[] { "crit", "b64" })
        {
            if (header.ContainsKey(name)) throw new JoseException(JoseError.UnsupportedHeader, name);
        }
    }

    private static JoseException Malformed(string message) => new(JoseError.Malformed, message);

    private static JoseException Invalid(string message) => new(JoseError.InvalidArgument, message);
}
