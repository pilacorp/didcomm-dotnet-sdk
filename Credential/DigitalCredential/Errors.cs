using Pila.CredentialSdk.DidComm.Credential.Jose;

namespace Pila.CredentialSdk.DidComm.Credential.DigitalCredential;

/// <summary>Why a token was rejected (Go dc.Code). The strings are part of the API.</summary>
public static class DigitalCredentialCode
{
    public const string Malformed = "MALFORMED";
    public const string TypInvalid = "TYP_INVALID";
    public const string IssuerNotSupported = "ISSUER_NOT_SUPPORTED";
    public const string IssuerNotAccepted = "ISSUER_NOT_ACCEPTED";
    public const string IssuerKeyNotFound = "ISSUER_KEY_NOT_FOUND";
    public const string IssuerKeyUnavailable = "ISSUER_KEY_UNAVAILABLE";
    public const string AlgNotAllowed = "ALG_NOT_ALLOWED";
    public const string SignatureInvalid = "SIGNATURE_INVALID";
    public const string DisclosureInvalid = "DISCLOSURE_INVALID";
    public const string Expired = "EXPIRED";
    public const string NotYetValid = "NOT_YET_VALID";
    public const string AudienceMismatch = "AUDIENCE_MISMATCH";
    public const string VctNotAccepted = "VCT_NOT_ACCEPTED";
    public const string KbMissing = "KB_MISSING";
    public const string KbUnexpected = "KB_UNEXPECTED";
    public const string KbUnsupported = "KB_UNSUPPORTED";
    public const string KbInvalid = "KB_INVALID";
    public const string KbAudienceMismatch = "KB_AUDIENCE_MISMATCH";
    public const string KbNonceMismatch = "KB_NONCE_MISMATCH";
    public const string KbSdHashMismatch = "KB_SD_HASH_MISMATCH";
    public const string TypeMetadataNotFound = "TYPE_METADATA_NOT_FOUND";
    public const string TypeMetadataUnavailable = "TYPE_METADATA_UNAVAILABLE";
    public const string TypeMetadataInvalid = "TYPE_METADATA_INVALID";
    public const string TypeMetadataViolated = "TYPE_METADATA_VIOLATED";
    /// <summary>The <see cref="VerifyOptions.IatCheck"/> function failed with an error that is not a rejection, so iat is unchecked.</summary>
    public const string IatCheckFailed = "IAT_CHECK_FAILED";
    public const string Revoked = "REVOKED";
    public const string Suspended = "SUSPENDED";
    public const string StatusNotAccepted = "STATUS_NOT_ACCEPTED";
    public const string StatusUnavailable = "STATUS_UNAVAILABLE";
}

/// <summary>A token that Parse or VerifyAsync rejected: <see cref="Code"/> says why, InnerException holds the cause.</summary>
public sealed class DigitalCredentialException : Exception
{
    public string Code { get; }

    public DigitalCredentialException(string code, string message, Exception? inner = null) : base($"dc: {code}: {message}", inner) => Code = code;
}

/// <summary>
/// The caller's arguments, options or dependencies are at fault, not the token (Go ErrPolicy). InnerException is
/// set only for an unsupported alg or a key that cannot verify (a <see cref="JoseException"/> of that class).
/// </summary>
public sealed class DcPolicyException : Exception
{
    public DcPolicyException(string message, JoseException? cause = null) : base("dc: invalid verify policy: " + message, cause) { }
}

/// <summary>The credential's cnf is in a form this SDK cannot use for Key Binding (Go ErrKeyBindingUnsupported).</summary>
public sealed class KeyBindingUnsupportedException : Exception
{
    public KeyBindingUnsupportedException(string message, Exception? inner = null)
        : base("dc: this SDK cannot use this credential's cnf for Key Binding: " + message, inner) { }
}

internal static class Errors
{
    /// <summary>Go errors.As: the first exception of type T on the chain.</summary>
    public static T? Find<T>(Exception? e) where T : Exception
    {
        for (; e != null; e = e.InnerException)
            if (e is T t) return t;
        return null;
    }

    /// <summary>Go errors.Is against a jose sentinel.</summary>
    public static bool Is(Exception? e, JoseError code)
    {
        for (; e != null; e = e.InnerException)
            if (e is JoseException j && j.Code == code) return true;
        return false;
    }

    public static JoseException Invalid(string message, Exception? inner = null) => new(JoseError.InvalidArgument, message, inner);

    public static JoseException Malformed(string message, Exception? inner = null) => new(JoseError.Malformed, message, inner);
}
