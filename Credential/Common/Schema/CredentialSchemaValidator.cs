using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Json.Schema;
using Pila.CredentialSdk.DidComm.Credential.Common.Processor;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Schema;

/// <summary>
/// Validates a credential against its credentialSchema entries (Go vc validateCredential, which uses
/// gojsonschema: draft 4 to 7 keywords, formats asserted). The schema "type" is not checked.
/// </summary>
public static class CredentialSchemaValidator
{
    private static readonly string[] Required = ["credentialSchema", "@context", "type", "issuer", "credentialSubject"];

    /// <summary>
    /// Throws unless every schema accepts the whole credential. <paramref name="loadSchema"/> supplies the schema
    /// bytes for an id; without it the id is fetched over http(s) with the @context loader's limits (public
    /// addresses only, 1 MiB, 10 s). Unlike Go, local files are never read.
    /// </summary>
    public static void Validate(IReadOnlyDictionary<string, object> credential, Func<string, byte[]>? loadSchema = null)
    {
        ArgumentNullException.ThrowIfNull(credential);
        var instance = JsonSerializer.SerializeToElement(credential);
        foreach (var name in Required)
        {
            if (!instance.TryGetProperty(name, out var value) || IsEmpty(value))
            {
                throw new InvalidOperationException($"{name} is required");
            }
        }

        var schemas = instance.GetProperty("credentialSchema");
        foreach (var entry in schemas.ValueKind == JsonValueKind.Array ? schemas.EnumerateArray().ToArray() : [schemas])
        {
            if (entry.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidOperationException("failed to unmarshal schema: credentialSchema entry is not an object");
            }
            if (!entry.TryGetProperty("id", out var idElement) || idElement.ValueKind == JsonValueKind.Null)
            {
                throw new InvalidOperationException("credentialSchema.id is required");
            }
            if (idElement.ValueKind != JsonValueKind.String || idElement.GetString() is not { Length: > 0 } id)
            {
                throw new InvalidOperationException("credentialSchema.id must be a non-empty string");
            }
            Validate(instance, id, loadSchema);
        }
    }

    private static void Validate(JsonElement instance, string id, Func<string, byte[]>? loadSchema)
    {
        EvaluationResults results;
        try
        {
            JsonSchema schema;
            if (loadSchema != null)
            {
                var bytes = loadSchema(id);
                if (bytes == null || bytes.Length == 0)
                {
                    throw new InvalidOperationException("failed to load schema via custom loader: schema is empty");
                }
                schema = Parse(Encoding.UTF8.GetString(bytes));
            }
            else
            {
                schema = Fetch(new Uri(id, UriKind.Absolute));
            }
            var options = new EvaluationOptions
            {
                EvaluateAs = SpecVersion.Draft7,
                RequireFormatValidation = true,
                OutputFormat = OutputFormat.List,
            };
            options.SchemaRegistry.Fetch = uri => Fetch(uri);
            results = schema.Evaluate(JsonSerializer.SerializeToNode(instance), options);
        }
        catch (Exception e) when (e is JsonException or UriFormatException or JsonSchemaException or ArgumentException
                                      or Newtonsoft.Json.JsonException)
        {
            throw new InvalidOperationException($"failed to validate schema: {e.Message}", e);
        }
        if (!results.IsValid)
        {
            var errors = results.Details.Where(d => d.Errors != null)
                .SelectMany(d => d.Errors!.Select(error => $"{d.InstanceLocation}: {error.Value}"));
            throw new InvalidOperationException("credential validation failed: " + string.Join("; ", errors));
        }
    }

    private static JsonSchema Fetch(Uri uri)
    {
        try
        {
            return Parse(ContextFetcher.FetchJson(uri).ToString(Newtonsoft.Json.Formatting.None));
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"failed to validate schema: {e.Message}", e);
        }
    }

    private static JsonSchema Parse(string text)
    {
        var node = JsonNode.Parse(text);
        // gojsonschema picks no dialect from $schema; every schema is read the draft 4-7 way.
        (node as JsonObject)?.Remove("$schema");
        ToDraft7(node);
        return JsonSchema.FromText(node?.ToJsonString() ?? "null");
    }

    // Draft 4 writes exclusiveMinimum/Maximum as a boolean beside minimum/maximum; later drafts as the bound.
    private static void ToDraft7(JsonNode? node)
    {
        if (node is JsonArray array)
        {
            foreach (var item in array) ToDraft7(item);
        }
        if (node is not JsonObject o) return;
        foreach (var (flag, bound) in new[] { ("exclusiveMinimum", "minimum"), ("exclusiveMaximum", "maximum") })
        {
            if (o[flag] is JsonValue v && v.TryGetValue<bool>(out var exclusive))
            {
                o.Remove(flag);
                if (exclusive && o[bound] is { } limit)
                {
                    o.Remove(bound);
                    o[flag] = limit.DeepClone();
                }
            }
        }
        foreach (var (_, child) in o.ToList()) ToDraft7(child);
    }

    private static bool IsEmpty(JsonElement v) => v.ValueKind switch
    {
        JsonValueKind.Null => true,
        JsonValueKind.String => v.GetString()!.Length == 0,
        JsonValueKind.Array => v.GetArrayLength() == 0,
        JsonValueKind.Object => !v.EnumerateObject().Any(),
        _ => false,
    };
}
