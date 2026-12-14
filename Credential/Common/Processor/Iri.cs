using System.Text.RegularExpressions;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Processor;

/// <summary>
/// json-gold v0.7.0 url.go: Resolve, RemoveBase and the dot-segment removal, over <see cref="GoUrl"/> as Go does.
/// A cast that fails here is where Go panics on a nil URL (json-gold ignores the error of url.Parse).
/// </summary>
internal static class Iri
{
    // json-gold's own URL splitter. Its \d is ASCII.
    private static readonly Regex Parser = new(
        @"^(?:([^:/?#]+):)?(?://((?:(([^:@]*)(?::([^:@]*))?)?@)?([^:/?#]*)(?::([0-9]*))?))?((((?:[^?#/]*/)*)([^?#]*))(?:\?([^#]*))?(?:#(.*))?)",
        RegexOptions.CultureInvariant);

    /// <summary>ld.Resolve: <paramref name="reference"/> against <paramref name="baseIri"/>.</summary>
    internal static string Resolve(string baseIri, string reference)
    {
        if (baseIri == "") return reference;
        if (reference.All(char.IsWhiteSpace)) return baseIri;

        var uri = GoUrl.Parse(GoUrl.ToBytes(baseIri));
        var bytes = GoUrl.ToBytes(reference);
        if (bytes.StartsWith('?'))
        {
            if (uri == null) throw Nil(baseIri);
            uri.Fragment = "";
            uri.RawQuery = bytes[1..];
            return GoUrl.FromBytes(uri.ToString());
        }
        var parsed = GoUrl.Parse(bytes) ?? throw Nil(reference);
        // A base Go could not parse is a nil pointer, which only a reference with a scheme never touches.
        if (uri == null && parsed.Scheme == "") throw Nil(baseIri);
        uri = (uri ?? new GoUrl()).ResolveReference(parsed);
        if (uri.Path != "") uri.Path = RemoveDotSegments(uri.Path, true);
        return GoUrl.FromBytes(uri.ToString());
    }

    private static InvalidCastException Nil(string iri) =>
        new($"malformed JSON-LD input: invalid IRI reference \"{iri}\"");

    private static string RemoveDotSegments(string path, bool hasAuthority)
    {
        var result = new System.Text.StringBuilder(path.StartsWith('/') ? "/" : "");
        var input = path.Split('/');
        var output = new List<string>();
        for (var i = 0; i < input.Length; i++)
        {
            if (input[i] == "." || input[i] == "" && input.Length - i > 1) continue;
            if (input[i] == "..")
            {
                if (hasAuthority || output.Count > 0 && output[^1] != "..")
                {
                    if (output.Count > 0) output.RemoveAt(output.Count - 1);
                }
                else
                {
                    output.Add("..");
                }
                continue;
            }
            output.Add(input[i]);
        }
        return result.Append(string.Join('/', output)).ToString();
    }

    private sealed class Split
    {
        public string Href = "", Protocol = "", Host = "", Auth = "", Hostname = "", Path = "", Query = "", Hash = "";
        public string Pathname = "", NormalizedPath = "", Authority = "";
    }

    // ld.ParseURL, the parts RemoveBase reads.
    private static Split ParseUrl(string href)
    {
        var rval = new Split { Href = href };
        var m = Parser.Match(href);
        if (m.Success)
        {
            rval.Protocol = m.Groups[1].Value;
            rval.Host = m.Groups[2].Value;
            rval.Auth = m.Groups[3].Value;
            rval.Hostname = m.Groups[6].Value;
            rval.Path = m.Groups[9].Value;
            rval.Query = m.Groups[12].Value;
            rval.Hash = m.Groups[13].Value;
            if (rval.Host != "" && rval.Path == "") rval.Path = "/";
            rval.Pathname = rval.Path;
            // parseAuthority
            if (!rval.Href.Contains(':') && rval.Href.StartsWith("//", StringComparison.Ordinal) && rval.Host == "")
            {
                rval.Pathname = rval.Pathname[2..]; // Go panics on a path shorter than 2
                var slash = rval.Pathname.IndexOf('/');
                if (slash < 0)
                {
                    rval.Authority = rval.Pathname;
                    rval.Pathname = "";
                }
                else
                {
                    rval.Authority = rval.Pathname[..slash];
                    rval.Pathname = rval.Pathname[slash..];
                }
            }
            else
            {
                rval.Authority = rval.Host;
                if (rval.Auth != "") rval.Authority = rval.Auth + "@" + rval.Authority;
            }
            rval.NormalizedPath = RemoveDotSegments(rval.Pathname, rval.Authority != "");
            if (rval.Protocol != "") rval.Protocol += ":";
            if (rval.Hash != "") rval.Hash = "#" + rval.Hash;
        }
        return rval;
    }

    /// <summary>ld.RemoveBase: <paramref name="iri"/> relative to <paramref name="baseIri"/> where it lies under it.</summary>
    internal static string RemoveBase(string baseIri, string iri)
    {
        var bytes = GoUrl.ToBytes(iri);
        var baseUrl = ParseUrl(GoUrl.ToBytes(baseIri));
        var root = "";
        if (baseUrl.Href != "") root += baseUrl.Protocol + "//" + baseUrl.Authority;
        else if (!bytes.StartsWith("//", StringComparison.Ordinal)) root += "//";
        if (!bytes.StartsWith(root, StringComparison.Ordinal)) return iri;

        var rel = ParseUrl(bytes[root.Length..]);
        var baseSegments = baseUrl.NormalizedPath.Split('/').ToList();
        var iriSegments = rel.NormalizedPath.Split('/').ToList();
        var last = rel.Hash.Length > 0 || rel.Query.Length > 0 ? 0 : 1;
        while (baseSegments.Count > 0 && iriSegments.Count > last && baseSegments[0] == iriSegments[0])
        {
            baseSegments.RemoveAt(0);
            iriSegments.RemoveAt(0);
        }

        var rval = new System.Text.StringBuilder();
        if (baseSegments.Count > 0)
        {
            if (!baseUrl.NormalizedPath.EndsWith('/') || baseSegments[0] == "") baseSegments.RemoveAt(baseSegments.Count - 1);
            foreach (var _ in baseSegments) rval.Append("../");
        }
        if (iriSegments.Count > 0) rval.Append(iriSegments[0]);
        for (var i = 1; i < iriSegments.Count; i++) rval.Append('/').Append(iriSegments[i]);
        if (rel.Query != "") rval.Append('?').Append(rel.Query);
        if (rel.Hash != "") rval.Append(rel.Hash);
        return GoUrl.FromBytes(rval.Length == 0 ? "./" : rval.ToString());
    }
}
