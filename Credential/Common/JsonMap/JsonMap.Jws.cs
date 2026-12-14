using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Newtonsoft.Json.Linq;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.Dto;
using Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd;
using Pila.CredentialSdk.DidComm.Credential.Common.Signers;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using static Pila.CredentialSdk.DidComm.Credential.Common.Util.Util;

namespace Pila.CredentialSdk.DidComm.Credential.Common.JsonMap;

// JsonWebSignature2020 and JwtProof2020. Neither signs created, proofPurpose or verificationMethod.
public partial class JsonMap
{
    /// <summary>
    /// Adds a JsonWebSignature2020 proof with the algorithm the signer declares, RS256 when it declares none
    /// (Go AddJWSProof).
    /// </summary>
    public void AddJwsProof(ISignerProvider signer, string verificationMethod, string proofPurpose)
    {
        ArgumentNullException.ThrowIfNull(signer);
        var alg = SignerProvider.AlgorithmOf(signer);
        AddJwsProof(signer.Sign, verificationMethod, proofPurpose, alg.Length == 0 ? "RS256" : alg);
    }

    /// <summary>
    /// Adds a JsonWebSignature2020 proof (low-level; the VC and VP APIs only verify it). <paramref name="sign"/>
    /// receives the signing input hashed with <paramref name="alg"/>'s SHA and returns the raw signature.
    /// </summary>
    public void AddJwsProof(Func<byte[], byte[]> sign, string verificationMethod, string proofPurpose, string alg = "RS256")
    {
        RequireSigningArguments(sign, verificationMethod, proofPurpose);
        var proof = NewProof(JsonWebSignature2020, verificationMethod, proofPurpose);
        var header = JwsDetached.EncodeHeader(alg);
        var input = JwsDetached.SigningInput(header, LegacyHexCanonicalize());
        var digest = alg switch
        {
            "ES256" or "RS256" or "PS256" => SHA256.HashData(input),
            "RS384" or "PS384" => SHA384.HashData(input),
            "RS512" or "PS512" => SHA512.HashData(input),
            _ => throw new NotSupportedException($"unsupported JWS alg: {alg}"),
        };
        var signature = sign(digest);
        if (alg == "ES256" ? signature.Length != 64 : signature.Length is 64 or 65)
        {
            throw new InvalidOperationException(
                $"JsonWebSignature2020 {alg}: the signer returned {signature.Length} bytes; it does not match the verification method");
        }
        proof.Jws = header + ".." + Base64UrlEncode(signature);
        AppendProof(proof);
    }

    private bool VerifyJws(DidDocument doc, Proof proof)
    {
        var vm = FindVm(doc, proof.VerificationMethod);
        if (vm.Type != JsonWebKey2020)
        {
            throw new InvalidOperationException($"expected {JsonWebKey2020} VM, got {vm.Type}");
        }
        var jwk = vm.PublicKeyJwk
            ?? throw new InvalidOperationException($"verification method '{vm.Id}' has no publicKeyJwk");
        var parts = JwsDetached.SplitDetachedJws(proof.Jws ?? "")
            ?? throw new InvalidOperationException("malformed detached JWS");
        var alg = JwsDetached.AlgFromEncodedHeader(parts[0]);
        var input = JwsDetached.SigningInput(parts[0], LegacyHexCanonicalize());
        var signature = JwsDetached.DecodeCanonicalSignature(parts[1]);
        switch (alg)
        {
            case "ES256":
                if (jwk.Crv != "P-256")
                {
                    throw new InvalidOperationException($"parse P-256 jwk: unsupported curve: {jwk.Crv}");
                }
                if (!EcdsaRawVerifier.VerifyP256(VerificationMethodMaterial.EcPublicKeyForKind(vm, VerificationMethodKeyKind.P256), SHA256.HashData(input), signature))
                {
                    throw new InvalidOperationException("JsonWebSignature2020 ES256 signature verification failed");
                }
                break;
            case "RS256" or "RS384" or "RS512" or "PS256" or "PS384" or "PS512":
                // Serialized by runtime type so n and e are read from whichever Jwk carries them.
                var members = JsonSerializer.SerializeToElement(jwk, jwk.GetType());
                string? Member(string name) =>
                    members.TryGetProperty(name, out var m) && m.ValueKind == JsonValueKind.String ? m.GetString() : null;
                RsaJwsVerifier.VerifyJwk(alg, jwk.Kty, Member("n"), Member("e"), input, signature);
                break;
            default:
                throw new NotSupportedException($"unsupported JsonWebSignature2020 alg: \"{alg}\"");
        }
        StrictPurposeCheck.Enforce(doc, vm, proof.ProofPurpose, proof.Created);
        return true;
    }

    // ------------------------------------------------------------------------------- JwtProof2020 (verify only)

    // The single proof object, when "proof" is one.
    private JsonElement? SingleProofObject() =>
        TryGetValue(ProofField, out var p) && p != null && ToElement(p) is { ValueKind: JsonValueKind.Object } o ? o : null;

    private static string? Text(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    // proof.verificationMethod, else the kid in the header of proof.jws.
    private string? JwtProofVerificationMethod()
    {
        if (SingleProofObject() is not { } proof)
        {
            return null;
        }
        if (Text(proof, "verificationMethod") is { Length: > 0 } vm)
        {
            return vm;
        }
        var jws = Text(proof, "jws") ?? "";
        var dot = jws.IndexOf('.');
        if (dot <= 0)
        {
            return null;
        }
        try
        {
            using var header = JsonDocument.Parse(JwsDetached.DecodeSegment(jws[..dot]));
            return header.RootElement.ValueKind == JsonValueKind.Object && Text(header.RootElement, "kid") is { Length: > 0 } kid
                ? kid
                : null;
        }
        catch (Exception e) when (e is FormatException or JsonException)
        {
            return null;
        }
    }

    private bool VerifyJwtProof2020(DidDocument doc, Proof proof)
    {
        var vmUrl = JwtProofVerificationMethod()
            ?? throw new InvalidOperationException("token is missing verification method id (kid/verificationMethod)");
        var vm = FindVm(doc, vmUrl);
        var publicKey = VerificationMethodMaterial.EcPublicKeyFromEntry(vm);
        var token = Text(SingleProofObject()!.Value, "jwt") is { Length: > 0 } jwt
            ? jwt
            : throw new InvalidOperationException("JWT token is missing");
        var parts = token.Split('.');
        if (parts.Length != 3)
        {
            throw new InvalidOperationException("invalid JWT format");
        }
        var signature = JwsDetached.DecodeCanonicalSignature(parts[2]);
        if (!IsCurve(publicKey, "secp256k1")
            || !Secp256k1.VerifySignature(publicKey.Q.GetEncoded(true), Encoding.UTF8.GetBytes(parts[0] + "." + parts[1]), signature))
        {
            return false;
        }
        // Go stops here, so a valid token attached to any other content passes. Bind it to the document.
        RequireTokenMatchesDocument(JwsDetached.DecodeSegment(parts[1]));
        StrictPurposeCheck.Enforce(doc, vm, "assertionMethod", proof.Created);
        return true;
    }

    // The document without proof must be the token's vc (or vp) object, or the payload itself without its
    // registered claims. A member that object omits may only come from the matching registered claim.
    private void RequireTokenMatchesDocument(byte[] payloadBytes)
    {
        var payload = SdJsonLd.ParseJson(Encoding.UTF8.GetString(payloadBytes)) as JObject
            ?? throw new InvalidOperationException("JwtProof2020: the token payload is not a JSON object");
        var expected = (payload["vc"] ?? payload["vp"]) as JObject;
        if (expected == null)
        {
            expected = (JObject)payload.DeepClone();
            foreach (var claim in new[] { "iss", "sub", "aud", "nbf", "iat", "exp", "jti", "nonce" })
            {
                expected.Remove(claim);
            }
        }
        var actual = BodyJObject();

        void FromClaim(JObject target, JObject source, string member, string claim, Func<JToken, JToken, bool> same)
        {
            if (source[member] == null && target[member] is { } value && payload[claim] is { } c && same(value, c))
            {
                target.Remove(member);
            }
        }
        static bool SameText(JToken value, JToken claim) =>
            claim.Type == JTokenType.String && JToken.DeepEquals(value, claim);
        static bool SameParty(JToken value, JToken claim) =>
            SameText(value, claim) || SameText(value is JObject { Count: 1 } o && o["id"] is { } id ? id : value, claim);
        static bool SameInstant(JToken value, JToken claim)
        {
            if (value.Type != JTokenType.String || claim.Type is not (JTokenType.Integer or JTokenType.Float))
            {
                return false;
            }
            try
            {
                return Rfc3339.Parse((string)value!).ToUnixTimeSeconds() == (long)Math.Floor((double)claim);
            }
            catch (FormatException)
            {
                return false;
            }
        }

        FromClaim(actual, expected, "issuer", "iss", SameParty);
        FromClaim(actual, expected, "holder", "iss", SameParty);
        FromClaim(actual, expected, "id", "jti", SameText);
        FromClaim(actual, expected, "issuanceDate", "nbf", SameInstant);
        FromClaim(actual, expected, "validFrom", "nbf", SameInstant);
        FromClaim(actual, expected, "expirationDate", "exp", SameInstant);
        FromClaim(actual, expected, "validUntil", "exp", SameInstant);
        if (actual["credentialSubject"] is JObject subject)
        {
            var signed = expected["credentialSubject"] as JObject;
            FromClaim(subject, signed ?? new JObject(), "id", "sub", SameText);
            if (expected["credentialSubject"] == null && !subject.HasValues)
            {
                actual.Remove("credentialSubject");
            }
        }

        if (!JToken.DeepEquals(actual, expected))
        {
            throw new InvalidOperationException("JwtProof2020: the token does not carry this document");
        }
    }
}
