using Pila.CredentialSdk.DidComm.Credential.Common.Util;

namespace Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;

public static class RevocationReasons
{
    public const string Superseded = "superseded";
    public const string KeyCompromise = "keyCompromise";

    public static bool IsHardRevocationReason(string? reason) =>
        KeyCompromise.Equals(reason, StringComparison.Ordinal);
}

public static class StrictPurposeCheck
{
    public static void Enforce(DidDocument doc, VerificationMethodEntry vm, string proofPurpose, string proofCreated)
    {
        if (RevocationReasons.IsHardRevocationReason(vm.RevocationReason))
        {
            throw new InvalidOperationException(
                $"verification method '{vm.Id}' revoked with hard reason '{vm.RevocationReason}'");
        }

        if (vm.Revoked != null)
        {
            var revoked = ParseTimestamp(vm.Revoked, $"verification method '{vm.Id}' revoked");
            var created = ParseTimestamp(proofCreated, "proof.created");
            if (created >= revoked)
            {
                throw new InvalidOperationException(
                    $"verification method '{vm.Id}' was revoked at {Rfc3339.FormatUtcSeconds(revoked)}; proof.created {Rfc3339.FormatUtcSeconds(created)} is not earlier");
            }
        }

        List<string>? arr = proofPurpose switch
        {
            "authentication" => doc.Authentication,
            "assertionMethod" => doc.AssertionMethod,
            _ => throw new InvalidOperationException($"unsupported proofPurpose '{proofPurpose}'")
        };

        if (!IdInArray(vm.Id, doc.Id, arr))
        {
            throw new InvalidOperationException(
                $"verification method '{vm.Id}' is not granted purpose '{proofPurpose}' on DID '{doc.Id}'");
        }
    }

    private static DateTimeOffset ParseTimestamp(string s, string what)
    {
        try
        {
            return Rfc3339.Parse(s);
        }
        catch (FormatException e)
        {
            throw new InvalidOperationException($"invalid {what} timestamp '{s}': {e.Message}", e);
        }
    }

    private static bool IdInArray(string vmId, string docId, List<string>? arr)
    {
        if (arr == null)
        {
            return false;
        }
        var frag = vmId.StartsWith(docId + "#", StringComparison.Ordinal)
            ? vmId[docId.Length..]
            : vmId;
        return arr.Any(refId => refId == vmId || refId == frag);
    }
}

public enum VerificationMethodKeyKind
{
    P256,
    Secp256k1,
    Unknown,
    Rsa
}

public static class VerificationMethodKeyKindExtensions
{
    /// <summary>Go VMKeyKind: decided by the key material only, never by the method's type string.</summary>
    public static VerificationMethodKeyKind FromEntry(VerificationMethodEntry? vm)
    {
        if (vm == null)
        {
            return VerificationMethodKeyKind.Unknown;
        }
        if (vm.PublicKeyJwk is { } jwk)
        {
            return (jwk.Kty, jwk.Crv) switch
            {
                ("EC", "secp256k1") => VerificationMethodKeyKind.Secp256k1,
                ("EC", "P-256") => VerificationMethodKeyKind.P256,
                ("RSA", _) => VerificationMethodKeyKind.Rsa,
                _ => VerificationMethodKeyKind.Unknown
            };
        }
        if (!string.IsNullOrEmpty(vm.PublicKeyHex))
        {
            return VerificationMethodKeyKind.Secp256k1;
        }
        if (!string.IsNullOrEmpty(vm.PublicKeyMultibase))
        {
            try
            {
                Multikey.PublicKeyFromMultibase(vm.PublicKeyMultibase); // P-256 only, point checked
                return VerificationMethodKeyKind.P256;
            }
            catch (Exception e) when (e is ArgumentException or InvalidOperationException)
            {
                return VerificationMethodKeyKind.Unknown;
            }
        }
        return VerificationMethodKeyKind.Unknown;
    }
}
