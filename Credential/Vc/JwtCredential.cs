using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Math;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.Dto;
using Pila.CredentialSdk.DidComm.Credential.Common.Jwt;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.Vc;

namespace Pila.CredentialSdk.DidComm.Credential.Vc;

/// <summary>
/// JWT Verifiable Credential implementation.
/// </summary>
public class JwtCredential : ICredential
{
    private string _signingInput; // JWT header.payload (base64 encoded)
    private Dictionary<string, object> _payloadData; // Parsed payload as CredentialData
    private string _signature; // JWT signature (if signed)
    private readonly VerificationMethodKeyKind _kind; // key kind the header names; Unknown for a parsed credential

    private JwtCredential(string signingInput, Dictionary<string, object> payloadData, string signature = "",
        VerificationMethodKeyKind kind = VerificationMethodKeyKind.Unknown)
    {
        _signingInput = signingInput;
        _payloadData = payloadData;
        _signature = signature;
        _kind = kind;
    }

    /// <summary>
    /// Creates a new JWT credential from CredentialContents.
    /// </summary>
    public static JwtCredential NewJwtCredential(CredentialContents vcc, params CredentialOpt[] opts)
    {
        var options = Credential.GetOptions(opts);

        // Convert CredentialContents to CredentialData
        var credentialData = CredentialHelper.SerializeCredentialContents(vcc);

        // Selective disclosure is issued as vc+sd-jwt only: refuse digests before resolving anything.
        using (var probe = JsonDocument.Parse(JsonSerializer.Serialize(credentialData)))
        {
            if (CarriesSdJwt(probe.RootElement))
            {
                throw new InvalidOperationException($"NewJwtCredential: contents carry SD-JWT digests: {SdJwtRequiresJose}");
            }
        }

        // Extract other claims from credentialContents
        var otherClaims = new Dictionary<string, object>();
        if (!string.IsNullOrEmpty(vcc.Issuer))
        {
            otherClaims["iss"] = vcc.Issuer;
        }
        if (vcc.Subject.Count > 0 && !string.IsNullOrEmpty(vcc.Subject[0].Id))
        {
            otherClaims["sub"] = vcc.Subject[0].Id;
        }
        if (vcc.ValidUntil != default(DateTime))
        {
            otherClaims["exp"] = ((DateTimeOffset)vcc.ValidUntil.ToUniversalTime()).ToUnixTimeSeconds();
        }
        if (vcc.ValidFrom != default(DateTime))
        {
            var unixTime = ((DateTimeOffset)vcc.ValidFrom.ToUniversalTime()).ToUnixTimeSeconds();
            otherClaims["iat"] = unixTime;
            otherClaims["nbf"] = unixTime;
        }
        if (!string.IsNullOrEmpty(vcc.Id))
        {
            otherClaims["jti"] = vcc.Id;
        }

        // Build payload with vc claim and other claims
        var payload = new Dictionary<string, object>
        {
            ["vc"] = credentialData
        };

        // Add other claims to payload
        foreach (var claim in otherClaims)
        {
            payload[claim.Key] = claim.Value;
        }

        // Resolve the issuer's assertionMethod VM so alg reflects the key it holds
        // and a kid that is absent or ungranted is caught here (Go jwt_credential.go).
        var resolver = options.Resolver;
        if (resolver == null)
        {
            if (options.IsOffline)
            {
                throw new InvalidOperationException(
                    "offline signing requires an injected resolver (use WithResolver)");
            }
            resolver = new VerificationMethodResolver(options.DidBaseUrl);
        }
        var signingVm = ResolveSigningVm.Resolve(vcc.Issuer, "assertionMethod", options.VerificationMethodKey, resolver);
        var kind = VerificationMethodKeyKindExtensions.FromEntry(signingVm.Vm);
        var alg = kind switch
        {
            VerificationMethodKeyKind.P256 => JwtVerifier.AlgES256,
            VerificationMethodKeyKind.Secp256k1 => JwtVerifier.AlgES256K,
            _ => throw new NotSupportedException(
                $"verification method '{signingVm.Url}' has an unsupported key type for JWT")
        };

        var header = new Dictionary<string, object>
        {
            ["typ"] = "JWT",
            ["alg"] = alg,
            ["kid"] = signingVm.Url
        };

        // Encode header and payload
        var headerJson = JsonSerializer.Serialize(header, new JsonSerializerOptions
        {
            WriteIndented = false
        });
        var headerEncoded = Util.Base64UrlEncode(Encoding.UTF8.GetBytes(headerJson));

        var payloadJson = JsonSerializer.Serialize(payload, new JsonSerializerOptions
        {
            WriteIndented = false
        });
        var payloadEncoded = Util.Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson));

        // Create signing input (header.payload)
        var signingInput = $"{headerEncoded}.{payloadEncoded}";

        var credential = new JwtCredential(signingInput, credentialData, "", kind);
        
        // Execute options if needed
        credential.ExecuteOptions(opts);

        return credential;
    }

    /// <summary>Go ErrSDJWTRequiresJOSE.</summary>
    public const string SdJwtRequiresJose = "selective disclosure requires the vc+sd-jwt (JOSE) format";

    /// <summary>Go carriesSDJWT: _sd_alg at the top or in vc, an _sd member anywhere, or a {"...": digest} element.</summary>
    private static bool CarriesSdJwt(JsonElement root)
    {
        if (root.ValueKind == JsonValueKind.Object)
        {
            if (root.TryGetProperty("_sd_alg", out _)) return true;
            if (root.TryGetProperty("vc", out var vc) && vc.ValueKind == JsonValueKind.Object && vc.TryGetProperty("_sd_alg", out _))
            {
                return true;
            }
        }
        return CarriesSdMachinery(root);
    }

    private static bool CarriesSdMachinery(JsonElement value)
    {
        switch (value.ValueKind)
        {
            case JsonValueKind.Object:
                if (value.TryGetProperty("_sd", out _)) return true;
                return value.EnumerateObject().Any(p => CarriesSdMachinery(p.Value));
            case JsonValueKind.Array:
                foreach (var child in value.EnumerateArray())
                {
                    if (child.ValueKind == JsonValueKind.Object && child.EnumerateObject().Count() == 1
                        && child.TryGetProperty("...", out _))
                    {
                        return true;
                    }
                    if (CarriesSdMachinery(child)) return true;
                }
                return false;
            default:
                return false;
        }
    }

    /// <summary>
    /// Parses a JWT credential from a JWT string.
    /// </summary>
    public static JwtCredential ParseJwtCredential(string rawJwt, params CredentialOpt[] opts)
    {
        var options = Credential.GetOptions(opts);

        if (string.IsNullOrEmpty(rawJwt))
        {
            throw new ArgumentException("JWT string is empty");
        }

        // Remove quotes if present
        rawJwt = rawJwt.Trim('"');

        // base64url has no "~": one means the SD-JWT combined form
        if (rawJwt.Contains('~'))
        {
            throw new ArgumentException($"ParseJwtCredential: token is in SD-JWT combined form: {SdJwtRequiresJose}");
        }

        // Split JWT into parts
        var parts = rawJwt.Split('.');
        if (parts.Length < 2)
        {
            throw new ArgumentException("Invalid JWT format");
        }

        // Extract the payload and header
        var headerEncoded = parts[0];
        var payloadEncoded = parts[1];
        var signature = parts.Length == 3 ? parts[2] : "";

        // Decode the payload
        var payloadBytes = Util.Base64UrlDecode(payloadEncoded);
        var payloadMap = JsonSerializer.Deserialize<Dictionary<string, object>>(
            Encoding.UTF8.GetString(payloadBytes),
            new JsonSerializerOptions { PropertyNameCaseInsensitive = true }
        );

        if (payloadMap == null)
        {
            throw new ArgumentException("Failed to unmarshal payload");
        }

        // Digests in the signed payload make it an SD-JWT whether or not a disclosure came with it
        using (var signed = JsonDocument.Parse(payloadBytes))
        {
            if (CarriesSdJwt(signed.RootElement))
            {
                throw new ArgumentException($"ParseJwtCredential: payload carries SD-JWT digests: {SdJwtRequiresJose}");
            }
        }

        // Store the vc claim in payload as payloadData
        if (!payloadMap.TryGetValue("vc", out var vcData) || vcData == null)
        {
            throw new ArgumentException("vc claim not found in JWT payload");
        }

        var vcMap = JsonSerializer.Deserialize<Dictionary<string, object>>(
            JsonSerializer.Serialize(vcData),
            new JsonSerializerOptions { PropertyNameCaseInsensitive = true }
        );

        if (vcMap == null)
        {
            throw new ArgumentException("vc claim is not a valid JSON object");
        }

        // Create signing input (header.payload)
        var signingInput = $"{headerEncoded}.{payloadEncoded}";

        var credential = new JwtCredential(signingInput, vcMap, signature);
        
        // Execute options if needed
        credential.ExecuteOptions(opts);

        return credential;
    }

    /// <summary>
    /// Adds a proof (signature) to the JWT credential.
    /// </summary>
    /// <remarks>
    /// Signs with the key kind of the verification method <see cref="NewJwtCredential"/>
    /// resolved: 64-byte low-S r||s, ES256 (P-256) or ES256K (secp256k1).
    /// </remarks>
    public void AddProof(string privateKeyHex, params CredentialOpt[] opts)
    {
        RefuseOverwrite(opts);
        var digest = Canonicalizer.ComputeDigest(Encoding.UTF8.GetBytes(_signingInput));
        var signature = _kind switch
        {
            VerificationMethodKeyKind.P256 => P256Signer.Sign(digest, privateKeyHex),
            VerificationMethodKeyKind.Secp256k1 => EcdsaSigner.Sign(digest, privateKeyHex)[..64],
            _ => throw new InvalidOperationException(
                "signing key kind is unknown; build the credential with NewJwtCredential")
        };
        _signature = Util.Base64UrlEncode(NormalizeLowS(signature, _kind));
    }

    /// <summary>
    /// Go refuseOverwrite: a second signature changes the credential's hash (and anything anchored on it), so it
    /// is refused unless the caller asks with <see cref="CredentialOpts.WithReplaceProof"/>.
    /// </summary>
    private void RefuseOverwrite(CredentialOpt[] opts)
    {
        if (!string.IsNullOrEmpty(_signature) && !Credential.GetOptions(opts).ReplaceProof)
        {
            throw new InvalidOperationException(
                "credential is already signed; pass WithReplaceProof to replace the signature");
        }
    }

    // Go signers emit low-S (go-ethereum crypto.Sign; signer.NormalizeLowS for
    // P-256); BouncyCastle does not, so s > n/2 is replaced by n - s.
    private static byte[] NormalizeLowS(byte[] rs, VerificationMethodKeyKind kind)
    {
        var n = SecNamedCurves.GetByName(kind == VerificationMethodKeyKind.P256 ? "secp256r1" : "secp256k1").N;
        var s = new BigInteger(1, rs, 32, 32);
        if (s.CompareTo(n.ShiftRight(1)) <= 0)
        {
            return rs;
        }
        var low = n.Subtract(s).ToByteArrayUnsigned();
        var result = new byte[64];
        Array.Copy(rs, result, 32);
        Array.Copy(low, 0, result, 64 - low.Length, low.Length);
        return result;
    }

    /// <summary>
    /// Gets the signing input (header.payload).
    /// </summary>
    public byte[] GetSigningInput()
    {
        return Encoding.UTF8.GetBytes(_signingInput);
    }

    public byte[] CreateProofSigning(byte[] docHash, Proof proof)
    {
        throw new NotSupportedException("createProofSigning applies to JSON-LD credentials only");
    }

    /// <summary>
    /// Adds a custom proof to the JWT credential.
    /// </summary>
    public void AddCustomProof(Proof proof, params CredentialOpt[] opts)
    {
        if (proof == null)
        {
            throw new ArgumentNullException(nameof(proof));
        }

        RefuseOverwrite(opts);

        if (proof.Signature == null || proof.Signature.Length == 0)
        {
            throw new ArgumentException("Proof signature cannot be empty");
        }

        // JWS carries 64-byte r||s; a trailing recovery id is trimmed (Go SigningKey.Accept).
        var signature = proof.Signature.Length == 65 ? proof.Signature[..64] : proof.Signature;
        if (signature.Length != 64)
        {
            throw new ArgumentException(
                $"signature must be 64-byte r||s (65 with a trailing recovery id is trimmed), got {signature.Length} bytes");
        }
        _signature = Util.Base64UrlEncode(signature);
    }

    /// <summary>
    /// Verifies the JWT credential.
    /// </summary>
    public void Verify(params CredentialOpt[] opts)
    {
        var optList = new List<CredentialOpt>(opts)
        {
            CredentialOpts.WithVerifyProof()
        };

        ExecuteOptions(optList.ToArray());
    }

    /// <summary>
    /// Serializes the credential to a JWT string.
    /// </summary>
    public object Serialize()
    {
        if (!string.IsNullOrEmpty(_signature))
        {
            // Signed JWT
            return $"{_signingInput}.{_signature}";
        }
        else
        {
            // Unsigned JWT
            return _signingInput;
        }
    }

    /// <summary>
    /// Gets the credential contents as JSON bytes.
    /// </summary>
    public byte[] GetContents()
    {
        var json = JsonSerializer.Serialize(_payloadData, new JsonSerializerOptions
        {
            WriteIndented = false
        });
        return Encoding.UTF8.GetBytes(json);
    }

    /// <summary>
    /// Gets the credential type.
    /// </summary>
    public new string GetType()
    {
        return "JWT";
    }

    /// <summary>
    /// Executes credential options (internal).
    /// </summary>
    public void ExecuteOptions(params CredentialOpt[] opts)
    {
        var options = Credential.GetOptions(opts);

        if (options.IsValidateSchema)
        {
            throw new NotImplementedException("Schema validation is not implemented yet.");
        }

        if (options.IsCheckExpiration)
        {
            // validFrom/validUntil describe the credential, nbf/exp the token: both are checked
            Common.Util.Validity.CheckPeriod("credential", _payloadData, options.Leeway);
            Common.Util.Validity.CheckTimeClaims(_signingInput, options.Leeway);
        }

        if (options.IsVerifyProof)
        {
            VerifyProof(options);
        }
    }

    /// <summary>
    /// Verifies the JWT proof, binding the signing key to the signer the payload
    /// names (issuer for a VC). Resolution goes through an injected resolver when
    /// supplied; otherwise through HTTP, unless offline mode forbids the network.
    /// </summary>
    private void VerifyProof(CredentialOptions options)
    {
        if (string.IsNullOrEmpty(_signature))
        {
            throw new InvalidOperationException("JWT signature is missing");
        }

        var parts = _signingInput.Split('.');
        if (parts.Length != 2)
        {
            throw new InvalidOperationException("Invalid JWT signing input format");
        }

        var resolver = ResolveResolver(options);
        var token = $"{_signingInput}.{_signature}";
        JwtVerifier.Verify(token, resolver);
    }

    private static IDidDocumentResolver ResolveResolver(CredentialOptions options)
    {
        if (options.Resolver != null)
        {
            return options.Resolver;
        }
        if (options.IsOffline)
        {
            throw new InvalidOperationException(
                "offline verification requires an injected resolver (use CredentialOpts.WithResolver)");
        }
        return new VerificationMethodResolver(options.DidBaseUrl);
    }
}

