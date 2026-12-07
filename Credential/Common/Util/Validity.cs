using System.Text.Json;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Util;

/// <summary>
/// Time checks behind WithCheckExpiration (Go <c>vcdm.CheckValidityPeriod</c> and <c>jwtutil.CheckTimeClaims</c>):
/// the document's validFrom/validUntil and, for a JWT, the token's nbf/exp, each widened by the leeway.
/// </summary>
public static class Validity
{
    public static void CheckPeriod(string what, IDictionary<string, object> doc, TimeSpan leeway)
    {
        var now = DateTimeOffset.UtcNow;
        var from = StringField(doc, "validFrom");
        if (from.Length > 0 && now + leeway < Rfc3339.Parse(from))
        {
            throw new InvalidOperationException($"{what} is not valid yet");
        }
        var until = StringField(doc, "validUntil");
        if (until.Length > 0 && now - leeway > Rfc3339.Parse(until))
        {
            throw new InvalidOperationException($"{what} is expired");
        }
    }

    /// <summary>nbf / exp of the signed payload. A present claim that is not a number is an error.</summary>
    public static void CheckTimeClaims(string signingInput, TimeSpan leeway)
    {
        var parts = signingInput.Split('.');
        if (parts.Length < 2)
        {
            throw new InvalidOperationException("invalid JWT signing input format");
        }
        using var payload = JsonDocument.Parse(Util.Base64UrlDecode(parts[1]));
        var now = DateTimeOffset.UtcNow;
        if (NumericClaim(payload.RootElement, "nbf") is { } nbf && now + leeway < DateTimeOffset.FromUnixTimeSeconds(nbf))
        {
            throw new InvalidOperationException("signature is not valid yet (nbf)");
        }
        if (NumericClaim(payload.RootElement, "exp") is { } exp && !(now - leeway < DateTimeOffset.FromUnixTimeSeconds(exp)))
        {
            throw new InvalidOperationException("signature expired (exp)");
        }
    }

    private static long? NumericClaim(JsonElement payload, string name)
    {
        if (!payload.TryGetProperty(name, out var v) || v.ValueKind == JsonValueKind.Null)
        {
            return null;
        }
        if (v.ValueKind != JsonValueKind.Number)
        {
            throw new InvalidOperationException($"claim \"{name}\" is not a number");
        }
        return (long)v.GetDouble();
    }

    private static string StringField(IDictionary<string, object> doc, string key)
    {
        if (!doc.TryGetValue(key, out var v) || v is null)
        {
            return "";
        }
        return v switch
        {
            string s => s,
            JsonElement { ValueKind: JsonValueKind.String } e => e.GetString() ?? "",
            JsonElement { ValueKind: JsonValueKind.Null } => "",
            DateTime d => d.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture),
            _ => throw new InvalidOperationException($"field \"{key}\" is not a string")
        };
    }
}
