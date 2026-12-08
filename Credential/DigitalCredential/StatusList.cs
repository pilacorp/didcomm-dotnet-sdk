using System.Globalization;
using System.IO.Compression;
using Org.BouncyCastle.Utilities.Zlib;
using Pila.CredentialSdk.DidComm.Credential.Jose;

namespace Pila.CredentialSdk.DidComm.Credential.DigitalCredential;

/// <summary>A status.status_list reference of a Referenced Token (draft-ietf-oauth-status-list-21 §6.2).</summary>
public sealed record StatusRef(string Uri, long Index)
{
    /// <summary>A valid URI and an index of 0 or more, else JoseException (InvalidArgument).</summary>
    public void Validate()
    {
        if (Uri == null || !Uris.Check(Uri)) throw Errors.Invalid("statuslist: Ref.Uri is not a URI (RFC 3986)");
        if (Index < 0) throw Errors.Invalid($"statuslist: Ref.Index {Index} is negative");
    }
}

/// <summary>
/// The raw status of the token <paramref name="reference"/> points to, from the Status List Token of
/// <paramref name="iss"/>. A <see cref="StatusListException"/> of kind IndexOutOfBounds is a definite answer; a
/// JoseException of class InvalidArgument means the wiring is wrong; anything else means "unavailable".
/// </summary>
public interface IStatusChecker
{
    Task<byte> GetStatusAsync(StatusRef reference, string iss, CancellationToken cancellationToken = default);
}

public enum StatusListError
{
    IndexOutOfBounds,
    UriNotSupported,
    TokenType,
    SubjectMismatch,
    IssuerMismatch,
    IssuedInFuture,
    TooOld,
}

public sealed class StatusListException : Exception
{
    public StatusListError Kind { get; }

    public StatusListException(StatusListError kind, string message) : base($"statuslist: {kind}: {message}") => Kind = kind;
}

/// <summary>The claims of a Status List Token to issue.</summary>
public sealed record StatusListTokenClaims
{
    /// <summary>The URI the token is served at.</summary>
    public string Sub { get; init; } = "";
    public DateTimeOffset IssuedAt { get; init; }
    public DateTimeOffset? Expiry { get; init; }
    /// <summary>How long a verifier may cache; zero writes no ttl.</summary>
    public TimeSpan Ttl { get; init; }
    /// <summary>Other claims, such as iss; must not hold sub, iat, exp, ttl or status_list.</summary>
    public IDictionary<string, object?>? Other { get; init; }
}

/// <summary>
/// The bit array of a Token Status List: entries of 1, 2, 4 or 8 bits, packed from the least significant bit.
/// Errors are InvalidOperationException wrapping a JoseException: InvalidArgument (the caller) or Malformed (decode).
/// </summary>
public sealed class StatusList
{
    private const int MaxListBytes = 16 << 20;
    public int Bits { get; }
    private readonly byte[] _b;

    private StatusList(int bits, byte[] b)
    {
        Bits = bits;
        _b = b;
    }

    public static StatusList New(int size, int bits)
    {
        if (!ValidBits(bits)) throw Bad($"bits {bits}, want 1, 2, 4 or 8");
        if (size < 0 || size > MaxListBytes * 8L / bits) throw Bad($"size {size} out of range for {bits}-bit entries");
        return new StatusList(bits, new byte[(int)(((long)size * bits + 7) / 8)]);
    }

    public static StatusList FromBytes(byte[] b, int bits)
    {
        if (!ValidBits(bits)) throw Bad($"bits {bits}, want 1, 2, 4 or 8");
        if (b.Length > MaxListBytes) throw Bad($"{b.Length} bytes, want at most {MaxListBytes}");
        return new StatusList(bits, (byte[])b.Clone());
    }

    /// <summary>Reads lst: strict base64url of a zlib stream (RFC 1950), at most 16 MiB inflated.</summary>
    public static StatusList Decode(string lst, int bits)
    {
        if (!ValidBits(bits)) throw Malformed($"bits {bits}, want 1, 2, 4 or 8");
        byte[] raw;
        try
        {
            raw = JoseJson.DecodeSegment(lst);
        }
        catch (JoseException e)
        {
            throw Malformed("lst: " + e.Message);
        }
        if (raw.Length >= 2 && (raw[1] & 0x20) != 0) throw Malformed("lst uses a preset dictionary");
        return new StatusList(bits, Inflate(raw));
    }

    // Not ZLibStream: it returns a truncated stream as if it were whole, without checking the Adler-32.
    private static byte[] Inflate(byte[] raw)
    {
        var z = new ZStream();
        z.inflateInit();
        z.next_in = raw;
        z.next_in_index = 0;
        z.avail_in = raw.Length;
        var output = new MemoryStream();
        var buffer = new byte[64 << 10];
        int rc;
        do
        {
            z.next_out = buffer;
            z.next_out_index = 0;
            z.avail_out = buffer.Length;
            rc = z.inflate(JZlib.Z_NO_FLUSH);
            output.Write(buffer, 0, buffer.Length - z.avail_out);
            if (output.Length > MaxListBytes) throw Malformed($"lst inflates past {MaxListBytes} bytes");
        }
        while (rc == JZlib.Z_OK);
        return rc == JZlib.Z_STREAM_END ? output.ToArray() : throw Malformed("lst is not a complete zlib stream: " + z.msg);
    }

    public int Entries() => (int)((long)_b.Length * 8 / Bits);
    public byte[] Bytes() => (byte[])_b.Clone();
    internal int Size => _b.Length;

    public int Get(int i)
    {
        var (at, shift) = Position(i);
        return (_b[at] >> shift) & Mask();
    }

    public void Set(int i, int v)
    {
        var (at, shift) = Position(i);
        if (v < 0 || v > Mask()) throw Bad($"value {v} does not fit in {Bits} bits");
        _b[at] = (byte)((_b[at] & ~(Mask() << shift)) | (v << shift));
    }

    /// <summary>lst: base64url(zlib(bytes)), best compression.</summary>
    public string Encode()
    {
        // ZLibStream writes nothing at all for no input; this is the empty zlib stream.
        if (_b.Length == 0) return JoseJson.EncodeSegment([0x78, 0xda, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01]);
        using var output = new MemoryStream();
        using (var zlib = new ZLibStream(output, CompressionLevel.SmallestSize, leaveOpen: true))
        {
            zlib.Write(_b, 0, _b.Length);
        }
        return JoseJson.EncodeSegment(output.ToArray());
    }

    /// <summary>Signs the list as a Status List Token (typ statuslist+jwt).</summary>
    public async Task<string> IssueTokenAsync(StatusListTokenClaims claims, IssuerSigningKey key, CancellationToken cancellationToken = default)
    {
        if (claims == null || key == null) throw Errors.Invalid("statuslist: nil claims or signing key");
        if (claims.Sub == null || !Uris.Check(claims.Sub)) throw Errors.Invalid("statuslist: Sub is not a URI");
        if (claims.IssuedAt == default) throw Errors.Invalid("statuslist: IssuedAt is required");
        if (claims.Ttl < TimeSpan.Zero) throw Errors.Invalid("statuslist: Ttl is negative");
        var payload = SelectiveDisclosure.CopyClaims(claims.Other);
        if (new[] { "sub", "iat", "exp", "ttl", "status_list" }.FirstOrDefault(payload.ContainsKey) is { } reserved)
            throw Errors.Invalid($"statuslist: Other holds \"{reserved}\", which the claims or the list write");
        if (payload.TryGetValue("nbf", out var nbf))
        {
            try
            {
                Jwt.NumericDate(nbf);
            }
            catch (JoseException e)
            {
                throw Errors.Invalid("statuslist: Other nbf: " + e.Message);
            }
        }
        payload["sub"] = claims.Sub;
        payload["iat"] = claims.IssuedAt.ToUnixTimeSeconds();
        if (claims.Expiry is { } exp) payload["exp"] = exp.ToUnixTimeSeconds();
        if (claims.Ttl != TimeSpan.Zero) payload["ttl"] = new JsonNumber(Seconds(claims.Ttl));
        payload["status_list"] = new Dictionary<string, object?> { ["bits"] = Bits, ["lst"] = Encode() };

        var header = new Dictionary<string, object?> { ["typ"] = "statuslist+jwt" };
        if (!string.IsNullOrEmpty(key.Kid)) header["kid"] = key.Kid;
        return await Jws.SignAsync(key.Signer, key.PublicKey, header, JoseJson.Encode(payload), cancellationToken).ConfigureAwait(false);
    }

    // Exact decimal seconds, no trailing zeros.
    private static string Seconds(TimeSpan t) =>
        ((decimal)t.Ticks / TimeSpan.TicksPerSecond).ToString("0.#########", CultureInfo.InvariantCulture);

    private int Mask() => (1 << Bits) - 1;

    private (int At, int Shift) Position(int i)
    {
        var n = Entries();
        if (i < 0 || i >= n) throw Bad($"index {i} outside [0, {n})");
        var perByte = 8 / Bits;
        return (i / perByte, (i % perByte) * Bits);
    }

    private static bool ValidBits(int bits) => bits is 1 or 2 or 4 or 8;

    private static InvalidOperationException Bad(string message) => new("statuslist: " + message, Errors.Invalid(message));

    private static InvalidOperationException Malformed(string message) => new("statuslist: " + message, Errors.Malformed(message));
}
