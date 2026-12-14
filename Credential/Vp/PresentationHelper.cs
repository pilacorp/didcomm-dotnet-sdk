using System.Text;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;
using Pila.CredentialSdk.DidComm.Credential.Vc;

namespace Pila.CredentialSdk.DidComm.Credential.Vp;

/// <summary>
/// Helper functions for presentation serialization and embedded-credential
/// verification. Mirrors Go credential/vp presentation_helper.go.
/// </summary>
internal static class PresentationHelper
{
    public static PresentationData ToData(IEnumerable<KeyValuePair<string, object?>> map)
    {
        var data = new PresentationData();
        foreach (var (key, value) in map) data[key] = value!;
        return data;
    }

    /// <summary>
    /// Serializes PresentationContents into presentation data. Embedded
    /// credentials must already be signed (their Serialize is called here).
    /// </summary>
    public static PresentationData SerializePresentationContents(PresentationContents vpc, List<object>? context = null)
    {
        ArgumentNullException.ThrowIfNull(vpc);
        context ??= vpc.Context;

        if (context.Count == 0 && string.IsNullOrEmpty(vpc.Id) && string.IsNullOrEmpty(vpc.Holder))
        {
            throw new ArgumentException("contents must have context, ID, or holder");
        }

        var json = new Dictionary<string, object?>();
        if (context.Count > 0) json["@context"] = CredentialHelper.SerializeContexts(context);
        if (!string.IsNullOrEmpty(vpc.Id)) json["id"] = vpc.Id;
        if (vpc.Types.Count > 0) json["type"] = Util.SerializeTypes(vpc.Types);
        if (!string.IsNullOrEmpty(vpc.Holder)) json["holder"] = vpc.Holder;
        if (CredentialHelper.Bound(vpc.ValidFromAt, vpc.ValidFrom) is { } validFrom) json["validFrom"] = CredentialHelper.FormatTime(validFrom);
        if (CredentialHelper.Bound(vpc.ValidUntilAt, vpc.ValidUntil) is { } validUntil) json["validUntil"] = CredentialHelper.FormatTime(validUntil);
        if (vpc.VerifiableCredentials.Count > 0)
        {
            json["verifiableCredential"] = vpc.VerifiableCredentials.Select((credential, i) =>
            {
                if (credential == null) throw new ArgumentException($"credential at index {i} is nil");
                try
                {
                    return credential.Serialize();
                }
                catch (InvalidOperationException e)
                {
                    throw new InvalidOperationException($"failed to serialize credential {i}: {e.Message}", e);
                }
            }).ToList();
        }

        return ToData((Dictionary<string, object?>)CredentialHelper.Model(json)!);
    }

    /// <summary>
    /// Verifies every embedded credential with the presentation's resolver and
    /// leeway, then the caller's vc options (which therefore win, except that a base URL among them is ignored as in Go).
    /// </summary>
    public static void VerifyCredentials(PresentationData data, PresentationOptions options)
    {
        var credentials = ParseCredentials(data);
        if (credentials.Count == 0)
        {
            throw new InvalidOperationException("credential input is nil");
        }

        var forwarded = new List<CredentialOpt>
        {
            // Go always forwards the presentation's resolver (built from its base URL), so a base URL the caller adds
            // to the credential options is never read: both SDKs consult the same registry.
            CredentialOpts.WithResolver(options.RequireResolver()),
            CredentialOpts.WithLeeway(options.Leeway),
        };
        if (options.IsOffline) forwarded.Add(CredentialOpts.WithOffline());
        forwarded.AddRange(options.VcOpts);

        for (var i = 0; i < credentials.Count; i++)
        {
            try
            {
                credentials[i].Verify(forwarded.ToArray());
            }
            catch (Exception e)
            {
                throw new InvalidOperationException($"failed to verify credential at index {i}: {e.Message}", e);
            }
        }
    }

    // The members Go's parsePresentationContents insists on before it verifies anything.
    private static List<ICredential> ParseCredentials(PresentationData data)
    {
        var members = (Dictionary<string, object?>)CredentialHelper.Model(data)!;

        if (members.GetValueOrDefault("@context") is List<object?> context
            && context.Any(c => c is not (string or Dictionary<string, object?>)))
        {
            throw new InvalidOperationException("failed to parse presentation contents: unsupported context type");
        }
        if (members.GetValueOrDefault("type") is not (string or List<object?>))
        {
            throw new InvalidOperationException("failed to parse presentation contents: unsupported type field");
        }
        foreach (var name in new[] { "validFrom", "validUntil" })
        {
            if (members.GetValueOrDefault(name) is string time && !Rfc3339.TryParse(time, out _))
            {
                throw new InvalidOperationException($"failed to parse presentation contents: failed to parse {name}");
            }
        }

        // A single value is as valid as an array (VCDM 2.0).
        var items = members.GetValueOrDefault("verifiableCredential") switch
        {
            null => new List<object?>(),
            List<object?> list => list,
            var one => [one],
        };
        return items.Select((item, i) =>
        {
            if (item == null) throw new InvalidOperationException($"credential at index {i} is nil");
            try
            {
                return Vc.Credential.ParseCredential(item is string token
                    ? Encoding.UTF8.GetBytes(token)
                    : CredentialHelper.GoJson(item));
            }
            catch (Exception e)
            {
                throw new InvalidOperationException($"failed to parse credential at index {i}: {e.Message}", e);
            }
        }).ToList();
    }
}
