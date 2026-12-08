using System.Text.Json;
using Newtonsoft.Json;
using JsonSerializer = System.Text.Json.JsonSerializer;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Dto;

/// <summary>
/// Represents a Linked Data Proof for a Verifiable Credential (W3C Data Integrity 1.0 §2.1). Properties without a
/// typed member are kept in <see cref="Extra"/>: the whole proof is hashed, so dropping one breaks the signature.
/// </summary>
public class Proof
{
    [JsonProperty("id", NullValueHandling = NullValueHandling.Ignore)]
    public string? Id { get; set; }

    [JsonProperty("type")]
    public string Type { get; set; } = string.Empty;

    [JsonProperty("created")]
    public string Created { get; set; } = string.Empty;

    [JsonProperty("expires", NullValueHandling = NullValueHandling.Ignore)]
    public string? Expires { get; set; }

    [JsonProperty("verificationMethod")]
    public string VerificationMethod { get; set; } = string.Empty;

    [JsonProperty("proofPurpose")]
    public string ProofPurpose { get; set; } = string.Empty;

    [JsonProperty("proofValue", NullValueHandling = NullValueHandling.Ignore)]
    public string? ProofValue { get; set; }

    [JsonProperty("jws", NullValueHandling = NullValueHandling.Ignore)]
    public string? Jws { get; set; }

    [JsonProperty("disclosures", NullValueHandling = NullValueHandling.Ignore)]
    public List<string>? Disclosures { get; set; }

    [JsonProperty("cryptosuite", NullValueHandling = NullValueHandling.Ignore)]
    public string? Cryptosuite { get; set; }

    [JsonProperty("challenge", NullValueHandling = NullValueHandling.Ignore)]
    public string? Challenge { get; set; }

    /// <summary>A single domain. A set of several stays in <see cref="Extra"/>; read either with <see cref="Domains"/>.</summary>
    [JsonProperty("domain", NullValueHandling = NullValueHandling.Ignore)]
    public string? Domain { get; set; }

    [JsonProperty("nonce", NullValueHandling = NullValueHandling.Ignore)]
    public string? Nonce { get; set; }

    /// <summary>One entry is written as a string, several as an array.</summary>
    [Newtonsoft.Json.JsonIgnore]
    public List<string>? PreviousProof { get; set; }

    [Newtonsoft.Json.JsonIgnore]
    public byte[]? Signature { get; set; }

    /// <summary>Every other property, as read. A set typed member wins over the same key here.</summary>
    [Newtonsoft.Json.JsonIgnore]
    public Dictionary<string, object>? Extra { get; set; }

    /// <summary>The domain or domains of the proof, empty when it names none.</summary>
    public IReadOnlyList<string> Domains()
    {
        if (!string.IsNullOrEmpty(Domain)) return [Domain];
        return Extra != null && Extra.TryGetValue("domain", out var raw) ? Strings(raw) ?? [] : [];
    }

    /// <summary>
    /// Builds a proof from a JSON proof object. Names match in any case, as Go; a value that does not fit its typed member goes
    /// to <see cref="Extra"/> unchanged. A null typed member counts as unset.
    /// </summary>
    public static Proof FromMap(IEnumerable<KeyValuePair<string, object>> map)
    {
        var proof = new Proof();
        foreach (var (key, value) in map)
        {
            if (!proof.TrySet(key, value))
            {
                (proof.Extra ??= new Dictionary<string, object>())[key] = value;
            }
        }
        return proof;
    }

    /// <summary>The JSON proof object: <see cref="Extra"/> first, then every non-empty typed member on top.</summary>
    public Dictionary<string, object> ToMap()
    {
        var map = Extra == null ? new Dictionary<string, object>() : new Dictionary<string, object>(Extra);
        void Put(string key, string? value)
        {
            if (!string.IsNullOrEmpty(value)) map[key] = value;
        }
        Put("id", Id);
        Put("type", Type);
        Put("created", Created);
        Put("expires", Expires);
        Put("verificationMethod", VerificationMethod);
        Put("proofPurpose", ProofPurpose);
        Put("cryptosuite", Cryptosuite);
        Put("challenge", Challenge);
        Put("domain", Domain);
        Put("nonce", Nonce);
        Put("proofValue", ProofValue);
        Put("jws", Jws);
        if (PreviousProof is { Count: > 0 })
        {
            map["previousProof"] = PreviousProof.Count == 1 ? PreviousProof[0] : PreviousProof;
        }
        if (Disclosures != null) map["disclosures"] = Disclosures;
        return map;
    }

    /// <summary>Null for no proof, the object for one, an array for several.</summary>
    public static object? SerializeProofs(IReadOnlyList<Proof> proofs) => proofs.Count switch
    {
        0 => null,
        1 => proofs[0].ToMap(),
        _ => proofs.Select(p => p.ToMap()).ToList()
    };

    private static readonly string[] Members =
    [
        "id", "type", "created", "expires", "verificationMethod", "proofPurpose", "cryptosuite", "challenge", "domain",
        "nonce", "previousProof", "proofValue", "jws"
    ];

    // False when the value does not fit a typed member, so the caller keeps it in Extra as read.
    private bool TrySet(string key, object? value)
    {
        // Go decodes with encoding/json, which matches member names case-insensitively.
        var name = Array.Find(Members, m => string.Equals(m, key, StringComparison.OrdinalIgnoreCase));
        if (name == null) return false;
        var el = JsonSerializer.SerializeToElement(value, GoShape.Deep);
        if (el.ValueKind == JsonValueKind.Null) return true;

        if (name is "domain" or "previousProof")
        {
            // A string or a set of strings; a null item reads as "".
            if (el.ValueKind != JsonValueKind.String && !(el.ValueKind == JsonValueKind.Array
                && el.EnumerateArray().All(e => e.ValueKind is JsonValueKind.String or JsonValueKind.Null))) return false;
            var all = el.ValueKind == JsonValueKind.String
                ? new List<string> { el.GetString()! }
                : el.EnumerateArray().Select(e => e.GetString() ?? "").ToList();
            if (all.Count == 0) return true;
            if (name == "previousProof") PreviousProof = all;
            else if (all is [{ Length: > 0 } one]) Domain = one;
            // Several domains, or the empty string, which is written back where an unset Domain is not.
            else (Extra ??= new Dictionary<string, object>())["domain"] =
                all.Count == 1 ? all[0] : all.Cast<object>().ToList();
            return true;
        }

        if (el.ValueKind != JsonValueKind.String) return false;
        var text = el.GetString()!;
        switch (name)
        {
            case "id": Id = text; break;
            case "type": Type = text; break;
            case "created": Created = text; break;
            case "expires": Expires = text; break;
            case "verificationMethod": VerificationMethod = text; break;
            case "proofPurpose": ProofPurpose = text; break;
            case "cryptosuite": Cryptosuite = text; break;
            case "challenge": Challenge = text; break;
            case "nonce": Nonce = text; break;
            case "proofValue": ProofValue = text; break;
            default: Jws = text; break;
        }
        return true;
    }

    // A string or an array of strings, else null.
    private static List<string>? Strings(object? value)
    {
        var el = JsonSerializer.SerializeToElement(value, GoShape.Deep);
        if (el.ValueKind == JsonValueKind.String) return [el.GetString()!];
        return el.ValueKind == JsonValueKind.Array && el.EnumerateArray().All(e => e.ValueKind == JsonValueKind.String)
            ? el.EnumerateArray().Select(e => e.GetString()!).ToList()
            : null;
    }
}
