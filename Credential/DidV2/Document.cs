using System.Text;
using System.Text.Json;
using Newtonsoft.Json.Linq;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto.Parameters;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;
using Pila.CredentialSdk.DidComm.Credential.Did;

namespace Pila.CredentialSdk.DidComm.Credential.DidV2;

public static class DidV2Document
{
    public static DidDocument GenerateDidDocument(
        string didPublicKey,
        string did,
        string hash,
        string issuerDid,
        byte didType = DidTypes.People,
        Dictionary<string, object>? metadata = null,
        params VerificationMethodSpec[] extraVms)
    {
        var docMetadata = metadata == null ? new Dictionary<string, object>() : new Dictionary<string, object>(metadata);
        var typeName = DidTypes.ToName(didType);
        docMetadata["type"] = typeName; // Go always writes it, "unknown" included
        if (!string.IsNullOrEmpty(hash)) docMetadata["hash"] = hash;

        var specs = new List<VerificationMethodSpec> { NewSpec(NewSecp256k1Vm(did, "#key-1", didPublicKey)) };
        specs.AddRange(extraVms);
        var built = NewVerificationMethods(specs.ToArray());
        return new DidDocument
        {
            Context = DocumentContext(built.Vms),
            Id = did,
            Controller = issuerDid,
            VerificationMethod = built.Vms,
            Authentication = built.Authentication,
            AssertionMethod = built.AssertionMethod,
            DidDocumentMetadata = SortObject(docMetadata)
        };
    }

    public static VerificationMethodSpec NewSpec(VerificationMethodEntry vm, params string[] purposes) =>
        new() { Vm = vm, Purposes = purposes.Length == 0 ? [] : purposes.ToList() };

    public static VerificationMethodEntry NewSecp256k1Vm(string did, string fragment, string publicKeyHex) =>
        new()
        {
            Id = DidDocuments.CanonicalVmId(did, fragment),
            Type = DidDocuments.Secp256k1VmType,
            Controller = did,
            PublicKeyHex = publicKeyHex
        };

    public static VerificationMethodEntry NewP256MultikeyVm(string did, string fragment, P256Xy xy)
    {
        ECPublicKeyParameters pub;
        try
        {
            var curve = SecNamedCurves.GetByName("secp256r1");
            var domain = new ECDomainParameters(curve.Curve, curve.G, curve.N, curve.H);
            pub = new ECPublicKeyParameters("EC", curve.Curve.DecodePoint(Hex.Decode("04" + xy.X + xy.Y)), domain);
        }
        catch (Exception e) when (e is ArgumentException or FormatException or NullReferenceException)
        {
            throw new InvalidOperationException("NewP256MultikeyVM requires a P-256 public key", e);
        }
        return new VerificationMethodEntry
        {
            Id = DidDocuments.CanonicalVmId(did, fragment),
            Type = DidDocuments.MultikeyVmType,
            Controller = did,
            PublicKeyMultibase = Multikey.EncodeP256(pub)
        };
    }

    public static (List<VerificationMethodEntry> Vms, List<string> Authentication, List<string> AssertionMethod) NewVerificationMethods(params VerificationMethodSpec[] specs)
    {
        var vms = new List<VerificationMethodEntry>();
        var authentication = new List<string>();
        var assertionMethod = new List<string>();
        foreach (var s in specs)
        {
            vms.Add(Copy(s.Vm)); // Go copies the struct: editing the document must not edit the spec
            var purposes = s.Purposes.Count == 0
                ? new List<string> { VerificationPurposes.Authentication, VerificationPurposes.AssertionMethod }
                : s.Purposes;
            foreach (var p in purposes)
            {
                if (p == VerificationPurposes.Authentication) authentication.Add(s.Vm.Id);
                else if (p == VerificationPurposes.AssertionMethod) assertionMethod.Add(s.Vm.Id);
                else throw new InvalidOperationException($"verification method {s.Vm.Id}: unsupported purpose: \"{p}\"");
            }
        }
        return (vms, authentication, assertionMethod);
    }

    public static void ValidateDidDocument(DidDocument doc)
    {
        if (doc == null) throw new InvalidOperationException("DID document is nil");
        var seen = new HashSet<string>();
        var methods = doc.VerificationMethod ?? [];
        for (var i = 0; i < methods.Count; i++)
        {
            var vm = methods[i];
            if (string.IsNullOrEmpty(vm.Id)) throw new InvalidOperationException($"verificationMethod[{i}]: id is empty");
            if (!seen.Add(vm.Id))
            {
                throw new InvalidOperationException($"verificationMethod: duplicate id {vm.Id} (#key-1 and #key-2 are reserved by GenerateDID)");
            }
            string expected;
            try { expected = VmTypeFor(vm); }
            catch (InvalidOperationException e) { throw new InvalidOperationException($"verificationMethod[{i}] ({vm.Id}): {e.Message}", e); }
            if (vm.Type != expected)
            {
                throw new InvalidOperationException(
                    $"verificationMethod[{i}] ({vm.Id}): type \"{vm.Type}\" does not match its key material: expected {expected}");
            }
        }
        foreach (var (name, refs) in new[] { ("authentication", doc.Authentication ?? []), ("assertionMethod", doc.AssertionMethod ?? []) })
        {
            foreach (var r in refs)
            {
                if (!seen.Contains(DidDocuments.CanonicalVmId(doc.Id, r)))
                {
                    throw new InvalidOperationException($"{name} references unknown verification method \"{r}\"");
                }
            }
        }
    }

    public static string HashDidDocument(DidDocument doc)
    {
        if (doc == null) throw new InvalidOperationException("DID document is nil");
        var marshaled = ToHashJson(doc);
        var canonical = Rfc8785.Transform(marshaled);
        return EthCrypto.Keccak256Hex(canonical);
    }

    /// <summary>
    /// Go's <c>json.Marshal(DIDDocument)</c>: a list or metadata the document does not carry is written as
    /// null (not empty), missing strings as "".
    /// </summary>
    public static string ToJson(DidDocument doc)
    {
        if (doc.ControllerValue is { ValueKind: not (JsonValueKind.String or JsonValueKind.Null) })
        {
            throw new InvalidOperationException("DID document controller must be a string");
        }
        var obj = new JObject
        {
            ["@context"] = ListToken(doc.Context),
            ["id"] = doc.Id ?? "",
            ["controller"] = doc.Controller ?? "",
            ["verificationMethod"] = doc.VerificationMethod == null ? null : new JArray(doc.VerificationMethod.Select(VmToken)),
            ["authentication"] = ListToken(doc.Authentication),
            ["assertionMethod"] = ListToken(doc.AssertionMethod),
            ["didDocumentMetadata"] = doc.DidDocumentMetadata == null ? null : MetadataToken(doc.DidDocumentMetadata)
        };
        return obj.ToString(Newtonsoft.Json.Formatting.None);
    }

    private static JArray? ListToken(List<string>? list) => list == null ? null : new JArray(list);

    // A JsonElement (non-string metadata read by ParseDidDocumentJson) is written as its own JSON, so numbers,
    // booleans and objects keep their type as in Go's map[string]any; JRaw also avoids recursing on deep values.
    private static JObject MetadataToken(Dictionary<string, object> meta)
    {
        var o = new JObject();
        foreach (var (k, v) in SortObject(meta))
        {
            o[k] = v switch
            {
                null => JValue.CreateNull(),
                JsonElement e => new JRaw(e.GetRawText()),
                Dictionary<string, object> d => MetadataToken(d),
                _ => JToken.FromObject(v)
            };
        }
        return o;
    }

    public static string ToHashJson(DidDocument doc) => ToJson(doc);

    public static DidDocument ParseDidDocumentJson(string json)
    {
        // Go's encoding/json nests up to 10000 levels.
        using var doc = JsonDocument.Parse(ReplaceLoneSurrogates(json), new JsonDocumentOptions { MaxDepth = 10000 });
        var root = doc.RootElement;
        // An absent or null member stays null, as Go's nil slice / map, so it is hashed as null.
        var result = new DidDocument
        {
            Context = ReadStringList(root, "@context")!,
            Id = ReadString(root, "id") ?? "",
            Controller = ReadString(root, "controller"),
            VerificationMethod = null!,
            Authentication = ReadStringList(root, "authentication"),
            AssertionMethod = ReadStringList(root, "assertionMethod"),
            DidDocumentMetadata = ReadMetadata(root)
        };
        if (TryGetMember(root, "verificationMethod", out var vms) && vms.ValueKind != JsonValueKind.Null)
        {
            result.VerificationMethod = vms.EnumerateArray().Select(ReadVm).ToList();
        }
        return result;
    }

    private static VerificationMethodEntry ReadVm(JsonElement vm)
    {
        if (vm.ValueKind == JsonValueKind.Null) return new VerificationMethodEntry();
        var revoked = ReadString(vm, "revoked");
        var entry = new ParsedVerificationMethod
        {
            Id = ReadString(vm, "id") ?? "",
            Type = ReadString(vm, "type") ?? "",
            Controller = ReadString(vm, "controller"),
            PublicKeyHex = ReadString(vm, "publicKeyHex"),
            PublicKeyMultibase = ReadString(vm, "publicKeyMultibase"),
            // Go types revoked as *time.Time: refuse what time.Parse refuses, keep json.Marshal's form.
            Revoked = revoked == null ? null : Rfc3339.Normalize(revoked),
            RevocationReason = ReadString(vm, "revocationReason")
        };
        // Go keeps publicKeyJwk as a free-form map: an empty one counts as absent.
        if (TryGetMember(vm, "publicKeyJwk", out var jwk) && jwk.ValueKind != JsonValueKind.Null
            && jwk.EnumerateObject().Any())
        {
            entry.PublicKeyJwk = new Jwk();
            entry.RawJwk = jwk.GetRawText();
        }
        return entry;
    }

    // Jwk holds only four members; the raw object is kept so the document hashes as Go's map does.
    private sealed class ParsedVerificationMethod : VerificationMethodEntry
    {
        public string? RawJwk { get; set; }
    }

    private static VerificationMethodEntry Copy(VerificationMethodEntry vm) => new()
    {
        Id = vm.Id,
        Type = vm.Type,
        Controller = vm.Controller,
        PublicKeyHex = vm.PublicKeyHex,
        PublicKeyJwk = vm.PublicKeyJwk,
        PublicKeyMultibase = vm.PublicKeyMultibase,
        Revoked = vm.Revoked,
        RevocationReason = vm.RevocationReason
    };

    private static JObject VmToken(VerificationMethodEntry vm)
    {
        var o = new JObject
        {
            ["id"] = vm.Id,
            ["type"] = vm.Type,
            ["controller"] = vm.Controller ?? ""
        };
        if (!string.IsNullOrEmpty(vm.PublicKeyHex)) o["publicKeyHex"] = vm.PublicKeyHex;
        if (vm is ParsedVerificationMethod { RawJwk: { } raw }) o["publicKeyJwk"] = new JRaw(raw);
        else if (vm.PublicKeyJwk is { } jwk)
        {
            var j = new JObject();
            foreach (var (name, value) in new[] { ("kty", jwk.Kty), ("crv", jwk.Crv), ("x", jwk.X), ("y", jwk.Y) })
            {
                if (!string.IsNullOrEmpty(value)) j[name] = value;
            }
            if (j.HasValues) o["publicKeyJwk"] = j;
        }
        if (!string.IsNullOrEmpty(vm.PublicKeyMultibase)) o["publicKeyMultibase"] = vm.PublicKeyMultibase;
        if (!string.IsNullOrEmpty(vm.Revoked)) o["revoked"] = vm.Revoked;
        if (!string.IsNullOrEmpty(vm.RevocationReason)) o["revocationReason"] = vm.RevocationReason;
        return o;
    }

    private static List<string> DocumentContext(List<VerificationMethodEntry> vms)
    {
        var ctx = new List<string> { "https://www.w3.org/ns/did/v1", "https://w3id.org/security/v1" };
        if (vms.Any(vm => vm.Type == DidDocuments.MultikeyVmType)) ctx.Add(DidDocuments.CidContext);
        return ctx;
    }

    private static string VmTypeFor(VerificationMethodEntry vm)
    {
        if (vm.PublicKeyJwk != null)
        {
            throw new InvalidOperationException("publicKeyJwk is not supported: publish secp256k1 as publicKeyHex or P-256 as publicKeyMultibase");
        }
        var hasHex = !string.IsNullOrEmpty(vm.PublicKeyHex);
        var hasMultibase = !string.IsNullOrEmpty(vm.PublicKeyMultibase);
        if (hasHex && hasMultibase) throw new InvalidOperationException("verification method must have publicKeyHex or publicKeyMultibase, not both");
        if (hasHex) return DidDocuments.Secp256k1VmType;
        if (hasMultibase) return DidDocuments.MultikeyVmType;
        throw new InvalidOperationException("verification method must have either publicKeyHex or publicKeyMultibase");
    }

    public static Dictionary<string, object> SortObject(Dictionary<string, object> input)
    {
        var output = new Dictionary<string, object>();
        foreach (var key in input.Keys.OrderBy(k => k, StringComparer.Ordinal))
        {
            var v = input[key];
            output[key] = v is Dictionary<string, object> nested ? SortObject(nested) : v;
        }
        return output;
    }

    // encoding/json matches struct members ignoring case; of several matches the last one wins.
    private static bool TryGetMember(JsonElement obj, string name, out JsonElement value)
    {
        value = default;
        var found = false;
        foreach (var p in obj.EnumerateObject())
        {
            if (!string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)) continue;
            value = p.Value;
            found = true;
        }
        return found;
    }

    private static string? ReadString(JsonElement obj, string name) =>
        TryGetMember(obj, name, out var el) && el.ValueKind != JsonValueKind.Null ? el.GetString() : null;

    private static List<string>? ReadStringList(JsonElement root, string name)
    {
        if (!TryGetMember(root, name, out var el) || el.ValueKind == JsonValueKind.Null) return null;
        return el.EnumerateArray().Select(item => item.GetString() ?? "").ToList();
    }

    private static Dictionary<string, object>? ReadMetadata(JsonElement root)
    {
        if (!TryGetMember(root, "didDocumentMetadata", out var el) || el.ValueKind == JsonValueKind.Null) return null;
        var map = new Dictionary<string, object>();
        foreach (var p in el.EnumerateObject())
        {
            map[p.Name] = p.Value.ValueKind == JsonValueKind.String ? p.Value.GetString()! : p.Value.Clone();
        }
        return map;
    }

    // Go's encoding/json decodes an unpaired \uD800-\uDFFF escape as U+FFFD; System.Text.Json throws on it.
    private static string ReplaceLoneSurrogates(string json)
    {
        if (!json.Contains("\\u", StringComparison.Ordinal)) return json;
        var sb = new StringBuilder(json.Length);
        var inString = false;
        for (var i = 0; i < json.Length; i++)
        {
            var c = json[i];
            if (c == '"') inString = !inString;
            if (!inString || c != '\\' || i + 1 >= json.Length)
            {
                sb.Append(c);
                continue;
            }
            if (json[i + 1] != 'u' || !TryHex4(json, i + 2, out var u) || !char.IsSurrogate(u))
            {
                sb.Append(c).Append(json[i + 1]); // copies the escaped char, so an escaped quote stays in the string
                i++;
                continue;
            }
            if (char.IsHighSurrogate(u) && i + 11 < json.Length && json[i + 6] == '\\' && json[i + 7] == 'u'
                && TryHex4(json, i + 8, out var low) && char.IsLowSurrogate(low))
            {
                sb.Append(json, i, 12);
                i += 11;
                continue;
            }
            sb.Append("\\ufffd");
            i += 5;
        }
        return sb.ToString();
    }

    private static bool TryHex4(string s, int at, out char c)
    {
        c = '\0';
        if (at + 4 > s.Length
            || !ushort.TryParse(s.AsSpan(at, 4), System.Globalization.NumberStyles.AllowHexSpecifier, null, out var v))
            return false;
        c = (char)v;
        return true;
    }
}
