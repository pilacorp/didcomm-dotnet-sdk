using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using static Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Jwt;

/// <summary>
/// Verifies ES256K / ES256 JWTs (vc+jwt / vp+jwt) with go-credential-sdk parity.
///
/// The verifier binds the header <c>kid</c> to the signer the payload names
/// (issuer for a credential, holder for a presentation): the document is
/// resolved by that signer DID, and the <c>kid</c> must name a verification
/// method inside THAT document. The header algorithm must match the key the
/// method holds, and the proof-purpose / revocation checks run after the
/// cryptographic check. See Go credential/common/jwt/verifier.go.
/// </summary>
public static class JwtVerifier
{
    public const string AlgES256K = "ES256K";
    public const string AlgES256 = "ES256";

    /// <summary>
    /// Verifies a JWT token, binding the signing key to the payload's signer.
    /// Throws when verification fails.
    /// </summary>
    public static void Verify(string tokenString, IDidDocumentResolver resolver)
    {
        if (resolver == null)
        {
            throw new InvalidOperationException("document resolver is not configured");
        }

        var parts = tokenString.Split('.');
        if (parts.Length != 3)
        {
            throw new InvalidOperationException("invalid JWT format");
        }

        var header = DecodeJson(parts[0], "header");
        var alg = GetString(header, "alg");
        if (alg != AlgES256K && alg != AlgES256)
        {
            throw new InvalidOperationException($"unsupported algorithm: {alg}");
        }

        var kid = GetString(header, "kid");
        if (string.IsNullOrEmpty(kid))
        {
            throw new InvalidOperationException("kid not found in header");
        }

        // Which property names the signer depends on the kind: a credential is
        // signed by its issuer, a presentation by its holder. Purpose and signer
        // come from the payload, never from the attacker-chosen kid.
        var body = DecodeJson(parts[1], "payload");
        var purpose = JwtProofPurpose(header, body);
        var signer = SignerDid(body, purpose);

        // Resolve the document for the signer the body names; FindVerificationMethod
        // then rejects a kid that does not belong to that signer's document.
        var doc = resolver.ResolveDocument(signer)
            ?? throw new InvalidOperationException($"failed to resolve DID document for '{signer}'");
        // Exact id match: a fragment-only kid is not accepted.
        var vm = ResolveSigningVm.FindVerificationMethod(doc, kid);

        // The header must not claim an algorithm the method's key cannot produce.
        var kind = VerificationMethodKeyKindExtensions.FromEntry(vm);
        if (kind == VerificationMethodKeyKind.Unknown)
        {
            throw new InvalidOperationException($"verification method '{vm.Id}' has an unrecognized key type");
        }
        var wantAlg = AlgForKeyKind(kind);
        if (alg != wantAlg)
        {
            throw new InvalidOperationException(
                $"JWT alg \"{alg}\" does not match verification method '{vm.Id}', which holds a {kind} key");
        }

        var publicKey = VerificationMethodMaterial.EcPublicKeyForKind(vm, kind);

        var signingString = parts[0] + "." + parts[1];
        byte[] signature;
        try
        {
            signature = RawUrlDecode(parts[2]);
        }
        catch (FormatException ex)
        {
            throw new InvalidOperationException($"invalid signature: {ex.Message}");
        }
        // JWS carries r||s only; Go VerifyECDSA rejects anything but 64 bytes.
        if (signature.Length != 64)
        {
            throw new InvalidOperationException(
                $"invalid signature length: got {signature.Length}, want 64");
        }

        // alg was matched to the key kind above.
        if (!VerifyEcdsa(signingString, signature, publicKey))
        {
            throw new InvalidOperationException("JWT signature verification failed");
        }

        var issuedAt = JwtIssuedAt(body);
        // JWTs carry no proof.created; the soft-revocation comparison uses iat.
        var softRevoked = !string.IsNullOrEmpty(vm.Revoked);
        if (softRevoked && issuedAt == null
            && !RevocationReasons.IsHardRevocationReason(vm.RevocationReason))
        {
            throw new InvalidOperationException(
                $"verification method '{vm.Id}' was revoked at {vm.Revoked} (missing iat for time-based revocation check)");
        }
        StrictPurposeCheck.Enforce(doc, vm, purpose, issuedAt ?? "");
    }

    /// <summary>The JOSE algorithm for a key kind; RSA and unknown keys are refused.</summary>
    public static string AlgForKeyKind(VerificationMethodKeyKind kind) => kind switch
    {
        VerificationMethodKeyKind.P256 => AlgES256,
        VerificationMethodKeyKind.Secp256k1 => AlgES256K,
        _ => throw new InvalidOperationException($"key kind {kind} is not supported for JWT")
    };

    /// <summary>
    /// A 64-byte r||s over SHA-256(signingString) on whatever curve the key is on (ES256K and ES256 differ only
    /// in that). High-S is accepted, as Go does.
    /// </summary>
    public static bool VerifyEcdsa(string signingString, byte[] signature, ECPublicKeyParameters publicKey) =>
        signature.Length == 64 && EcdsaRawVerifier.Verify(
            publicKey, Canonicalizer.ComputeDigest(Encoding.UTF8.GetBytes(signingString)), signature);

    // --- proof purpose -------------------------------------------------------

    private static string JwtProofPurpose(Dictionary<string, JsonElement> header, Dictionary<string, JsonElement> body)
    {
        var carried = PurposeFromBody(body);
        var declared = PurposeFromTyp(header);
        if (carried.Length != 0 && declared.Length != 0 && carried != declared)
        {
            throw new InvalidOperationException(
                $"JWT typ {GetString(header, "typ")} implies proofPurpose {declared} but its payload is a {DocumentKind(carried)}");
        }
        if (carried.Length != 0)
        {
            return carried;
        }
        if (declared.Length != 0)
        {
            return declared;
        }
        throw new InvalidOperationException(
            "JWT has neither vc/vp claims nor vc+jwt/vp+jwt typ; cannot determine proofPurpose");
    }

    private static string PurposeFromTyp(Dictionary<string, JsonElement> header) => GetString(header, "typ") switch
    {
        "vc+jwt" or "application/vc+jwt" or "vc+sd-jwt" or "application/vc+sd-jwt" => "assertionMethod",
        "vp+jwt" or "application/vp+jwt" => "authentication",
        _ => ""
    };

    private static string PurposeFromBody(Dictionary<string, JsonElement> body)
    {
        var hasVc = body.ContainsKey("vc");
        var hasVp = body.ContainsKey("vp");
        if (hasVc && hasVp)
        {
            throw new InvalidOperationException("JWT carries both vc and vp claims; its kind is ambiguous");
        }
        if (hasVc)
        {
            return "assertionMethod";
        }
        if (hasVp)
        {
            return "authentication";
        }
        if (body.TryGetValue("type", out var type))
        {
            if (type.ValueKind == JsonValueKind.Array)
            {
                var found = "";
                foreach (var v in type.EnumerateArray())
                {
                    var p = PurposeFromType(v.ValueKind == JsonValueKind.String ? v.GetString()! : "");
                    if (p.Length == 0)
                    {
                        continue;
                    }
                    if (found.Length != 0 && found != p)
                    {
                        throw new InvalidOperationException(
                            "JWT type names both a credential and a presentation; its kind is ambiguous");
                    }
                    found = p;
                }
                return found;
            }
            if (type.ValueKind == JsonValueKind.String)
            {
                return PurposeFromType(type.GetString()!);
            }
        }
        return "";
    }

    private static string PurposeFromType(string t) => t switch
    {
        "VerifiableCredential" => "assertionMethod",
        "VerifiablePresentation" => "authentication",
        _ => ""
    };

    private static string DocumentKind(string purpose) =>
        purpose == "assertionMethod" ? "credential" : "presentation";

    // --- signer --------------------------------------------------------------

    private static string SignerDid(Dictionary<string, JsonElement> body, string purpose)
    {
        var field = purpose == "assertionMethod" ? "issuer" : "holder";

        // VC 1.1 nests the document under a vc/vp claim; read the property there
        // when present so a nested issuer cannot disagree with iss unnoticed.
        var doc = body;
        if (body.TryGetValue("vc", out var vc) && vc.ValueKind == JsonValueKind.Object)
        {
            doc = ToDict(vc);
        }
        else if (body.TryGetValue("vp", out var vp) && vp.ValueKind == JsonValueKind.Object)
        {
            doc = ToDict(vp);
        }

        // Guard against a case-variant duplicate key: a downstream consumer that
        // matches the field case-insensitively would read a value this lookup
        // never sees, letting a signer name the victim under an unchecked key.
        foreach (var k in doc.Keys)
        {
            // Go's strings.EqualFold also folds U+017F to 's'; OrdinalIgnoreCase does not.
            if (k != field && k.Replace('\u017f', 's').Equals(field, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    $"JWT carries \"{k}\", which differs from {field} only by case");
            }
        }

        var present = doc.TryGetValue(field, out var fieldVal);
        var claimed = present ? DidFromClaim(fieldVal) : "";
        if (present && claimed.Length == 0)
        {
            throw new InvalidOperationException(
                $"JWT {field} must be a string or an object with a string id");
        }

        var iss = GetString(body, "iss");
        if (iss.Length != 0 && claimed.Length != 0 && iss != claimed)
        {
            throw new InvalidOperationException($"JWT iss \"{iss}\" does not match {field} \"{claimed}\"");
        }
        if (iss.Length != 0)
        {
            return iss;
        }
        if (claimed.Length != 0)
        {
            return claimed;
        }
        throw new InvalidOperationException($"JWT names no signer: both iss and {field} are absent");
    }

    private static string DidFromClaim(JsonElement v)
    {
        if (v.ValueKind == JsonValueKind.String)
        {
            return v.GetString() ?? "";
        }
        if (v.ValueKind == JsonValueKind.Object
            && v.TryGetProperty("id", out var id) && id.ValueKind == JsonValueKind.String)
        {
            return id.GetString() ?? "";
        }
        return "";
    }

    // --- misc ---------------------------------------------------------------

    private static string? JwtIssuedAt(Dictionary<string, JsonElement> body) =>
        JwtClaims.NumericClaim(JsonSerializer.SerializeToElement(body, GoShape.Deep), "iat") is { } seconds
            ? Rfc3339.FormatUtcSeconds(DateTimeOffset.FromUnixTimeSeconds(seconds))
            : null;

    private static Dictionary<string, JsonElement> DecodeJson(string b64, string what)
    {
        try
        {
            var bytes = RawUrlDecode(b64);
            using var document = GoShape.ParseDocument(bytes);
            var members = document.RootElement.Clone().Deserialize<Dictionary<string, JsonElement>>(GoShape.Deep)
                ?? throw new InvalidOperationException($"invalid {what}: empty JSON");
            // Go decodes into float64 and refuses a number that does not fit, wherever it is.
            if (!members.Values.All(FitsFloat64))
            {
                throw new InvalidOperationException($"invalid {what}: number out of range");
            }
            return members;
        }
        catch (Exception ex) when (ex is FormatException or JsonException)
        {
            throw new InvalidOperationException($"invalid {what}: {ex.Message}");
        }
    }

    private static bool FitsFloat64(JsonElement e) => e.ValueKind switch
    {
        JsonValueKind.Number => e.TryGetDouble(out var d) && double.IsFinite(d),
        JsonValueKind.Array => e.EnumerateArray().All(FitsFloat64),
        JsonValueKind.Object => e.EnumerateObject().All(p => FitsFloat64(p.Value)),
        _ => true,
    };

    private static Dictionary<string, JsonElement> ToDict(JsonElement obj)
    {
        var d = new Dictionary<string, JsonElement>();
        foreach (var p in obj.EnumerateObject())
        {
            d[p.Name] = p.Value;
        }
        return d;
    }

    private static string GetString(Dictionary<string, JsonElement> d, string key) =>
        d.TryGetValue(key, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
}
