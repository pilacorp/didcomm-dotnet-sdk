using System.Globalization;
using System.Text;
using Pila.CredentialSdk.DidComm.Credential.Jose;

namespace Pila.CredentialSdk.DidComm.Credential.DigitalCredential;

/// <summary>The type to fetch, and the integrity the referring link gives it (null or "" for none).</summary>
public sealed record TypeMetadataRef(string Vct, string? Integrity = null);

/// <summary>
/// Returns the exact bytes of a type's document. Not found is a <see cref="TypeMetadataException"/> of kind NotFound.
/// </summary>
public interface ITypeMetadataResolver
{
    Task<byte[]> GetMetadataAsync(TypeMetadataRef reference, CancellationToken cancellationToken = default);
}

/// <summary>The merged Type Metadata of a type and the types it extends (draft-ietf-oauth-sd-jwt-vc-19 §5).</summary>
public sealed class TypeMetadata
{
    private const int MaxChain = 8;
    private const int MaxClaimVisits = 1 << 20;

    private readonly List<ClaimMetadata> _claims;
    private readonly List<TypeDisplay>? _display;
    private readonly List<byte[]> _documents;

    private TypeMetadata(string vct, List<string> chain, string name, string description, List<TypeDisplay>? display,
        List<ClaimMetadata> claims, List<byte[]> documents)
    {
        Vct = vct;
        Chain = chain.AsReadOnly();
        Name = name;
        Description = description;
        _display = display;
        _claims = claims;
        _documents = documents;
    }

    public string Vct { get; }
    /// <summary>The type and every type it extends, nearest first.</summary>
    public IReadOnlyList<string> Chain { get; }
    public string Name { get; }
    public string Description { get; }
    /// <summary>A copy.</summary>
    public IReadOnlyList<TypeDisplay>? Display => _display?.Select(Copy).ToList();
    /// <summary>A copy; an unset sd reads "allowed".</summary>
    public IReadOnlyList<ClaimMetadata> Claims => _claims.Select(Copy).ToList();
    /// <summary>The documents as retrieved, the type's own first. A copy.</summary>
    public IReadOnlyList<byte[]> Documents => _documents.Select(d => (byte[])d.Clone()).ToList();

    private static TypeDisplay Copy(TypeDisplay d) => d.Rendering is not { } r ? d : d with
    {
        Rendering = r with { SvgTemplates = r.SvgTemplates?.ToList() },
    };

    private static ClaimMetadata Copy(ClaimMetadata c) => c with { Path = c.Path.ToList(), Display = c.Display?.ToList() };

    /// <summary>
    /// Fetches the type and its extends chain (at most 8 documents), checks integrity, structure and vct, then merges
    /// claim metadata from the furthest parent down. All documents are fetched before any claims are read.
    /// </summary>
    public static async Task<TypeMetadata> LoadAsync(ITypeMetadataResolver resolver, TypeMetadataRef reference,
        CancellationToken cancellationToken = default)
    {
        if (resolver == null || reference == null || string.IsNullOrEmpty(reference.Vct))
            throw Errors.Invalid("typemeta: Load needs a resolver and a vct");
        var documents = new List<ReadDocument>();
        var raws = new List<byte[]>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var next = reference; ;)
        {
            cancellationToken.ThrowIfCancellationRequested();
            byte[] raw;
            try
            {
                raw = await resolver.GetMetadataAsync(next, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (documents.Count > 0 && Errors.Find<TypeMetadataException>(e)?.Kind == TypeMetadataError.NotFound)
            {
                throw ReadDocument.Invalid($"document {documents.Count} of the extends chain is not found");
            }
            if (raw == null || raw.Length > ReadDocument.MaxBytes)
                throw ReadDocument.Invalid($"document {documents.Count} of the chain is missing or over {ReadDocument.MaxBytes} bytes");
            if (!string.IsNullOrEmpty(next.Integrity)) TypeMetadataIntegrity.Check(raw, next.Integrity);
            var d = ReadDocument.Read(raw);
            if (d.Vct != next.Vct) throw ReadDocument.Invalid($"document {documents.Count} of the chain has a vct other than the type that led to it");
            documents.Add(d);
            raws.Add((byte[])raw.Clone());
            seen.Add(d.Vct);
            if (d.Extends == null) break;
            if (seen.Contains(d.Extends))
                throw new TypeMetadataException(TypeMetadataError.Cycle, $"document {documents.Count - 1} of the chain extends a type already in it");
            if (documents.Count == MaxChain) throw ReadDocument.Invalid($"the extends chain is over {MaxChain} documents");
            next = new TypeMetadataRef(d.Extends, d.ExtendsIntegrity);
        }

        var chain = documents.Select(d => d.Vct).ToList();
        List<TypeDisplay>? display = null;
        var merged = new List<ClaimEntry>();
        for (var i = documents.Count - 1; i >= 0; i--)
        {
            var d = documents[i];
            display = d.Display ?? display;
            var claims = d.ReadClaims();
            ReadDocument.CheckSvgIds(claims);
            merged = Merge(merged, claims);
            ReadDocument.CheckSvgIds(merged);
        }
        var result = merged.Select(c => c.HasSd ? c.Claim : c.Claim with { Sd = "allowed" }).ToList();
        return new TypeMetadata(reference.Vct, chain, documents[0].Name, documents[0].Description, display, result, raws);
    }

    // A claim with an identical path overrides what it sets; the others are appended.
    private static List<ClaimEntry> Merge(List<ClaimEntry> inherited, List<ClaimEntry> child)
    {
        var output = inherited.ToList();
        var byPath = inherited.Select((c, i) => (Key: PathKey(c.Claim.Path), i)).ToLookup(p => p.Key, p => p.i, StringComparer.Ordinal);
        foreach (var c in child)
        {
            var matched = false;
            foreach (var j in byPath[PathKey(c.Claim.Path)])
            {
                matched = true;
                var p = output[j];
                var claim = p.Claim;
                if (c.HasSd)
                {
                    if (p.HasSd && claim.Sd != "allowed" && c.Claim.Sd != claim.Sd)
                        throw new TypeMetadataException(TypeMetadataError.Claims, "a claim changes an inherited sd of " + claim.Sd);
                    claim = claim with { Sd = c.Claim.Sd };
                }
                if (c.HasMandatory)
                {
                    if (claim.Mandatory && !c.Claim.Mandatory)
                        throw new TypeMetadataException(TypeMetadataError.Claims, "a claim changes an inherited mandatory true to false");
                    claim = claim with { Mandatory = c.Claim.Mandatory };
                }
                if (c.HasDisplay) claim = claim with { Display = c.Claim.Display };
                if (c.HasSvgId) claim = claim with { SvgId = c.Claim.SvgId };
                output[j] = new ClaimEntry(claim, p.HasDisplay || c.HasDisplay, p.HasMandatory || c.HasMandatory,
                    p.HasSd || c.HasSd, p.HasSvgId || c.HasSvgId);
            }
            if (!matched) output.Add(c);
        }
        return output;
    }

    private static string PathKey(IReadOnlyList<object?> path) => string.Concat(path.Select(el => el switch
    {
        string s => $"s{s.Length}:{s}",
        int or long => $"i{el};",
        _ => "n",
    }));

    // ---- claim metadata validation (§5.6) --------------------------------------

    /// <summary>
    /// Checks the payload as issued (<see cref="Recreated.Issued"/>). With <paramref name="allDisclosures"/> (the
    /// holder, or the issuer) undisclosed digests are decoys. Throws kind Violated, or Claims over the work budget.
    /// </summary>
    public void ValidateClaims(ClaimNode issued, bool allDisclosures = false)
    {
        if (issued == null) throw Errors.Invalid("typemeta: ValidateClaims of a nil payload");
        var budget = MaxClaimVisits;
        for (var i = 0; i < _claims.Count; i++)
        {
            if (Check(_claims[i], issued, allDisclosures, ref budget) is { } why)
                throw new TypeMetadataException(TypeMetadataError.Violated, $"claims[{i}] with path {Format(_claims[i].Path)}: {why}");
        }
    }

    // Null when satisfied.
    private static string? Check(ClaimMetadata claim, ClaimNode root, bool all, ref int budget)
    {
        var selected = new List<ClaimNode> { root };
        foreach (var el in claim.Path)
        {
            var key = el as string;
            var keyCost = key == null ? 1 : 1 + Encoding.UTF8.GetByteCount(key) / 64;
            var next = new List<ClaimNode>();
            foreach (var n in selected)
            {
                if (n.Hidden) continue;
                budget -= key == null && (el == null || all) ? n.Elements?.Count ?? 0 : keyCost;
                if (budget < 0)
                    throw new TypeMetadataException(TypeMetadataError.Claims, $"checking the payload needs over {MaxClaimVisits} units, the SDK's limit");
                if (key != null)
                {
                    if (n.Fields == null) return "a key is selected in a value that is not an object";
                    if (n.Fields.TryGetValue(key, out var field)) next.Add(field);
                    else if (claim.Mandatory && (all || n.HiddenFields == 0)) return "a mandatory claim is not in the credential";
                    continue;
                }
                if (n.Elements == null) return "an array element is selected in a value that is not an array";
                var elements = all ? n.Elements.Where(e => !e.Hidden).ToList() : n.Elements;
                if (el is not (int or long)) next.AddRange(elements);
                else if (Convert.ToInt64(el) is var index && index < elements.Count) next.Add(elements[(int)index]);
                else if (claim.Mandatory) return "a mandatory claim is not in the credential";
            }
            selected = next;
        }
        foreach (var n in selected)
        {
            var sd = n.Disclosed || n.Hidden;
            if (claim.Sd == "always" && !sd) return "a selected claim is not selectively disclosable, and sd is always";
            if (claim.Sd == "never" && sd) return "a selected claim is selectively disclosable, and sd is never";
        }
        return null;
    }

    /// <summary>The check at issuance: the plain payload, with the paths to disclose marked.</summary>
    public void ValidateIssuance(IReadOnlyDictionary<string, object?> payload, IReadOnlyList<IReadOnlyList<object?>>? disclose)
    {
        if (payload == null) throw Errors.Invalid("typemeta: ValidateIssuance of a nil payload");
        var root = Node(payload);
        foreach (var path in disclose ?? [])
        {
            if (path is not { Count: > 0 }) throw Errors.Invalid("typemeta: an empty disclose path");
            var n = root;
            foreach (var el in path)
            {
                n = el switch
                {
                    string key when n.Fields != null && n.Fields.TryGetValue(key, out var field) => field,
                    int i when i >= 0 && i < (n.Elements?.Count ?? 0) => n.Elements![i],
                    _ => throw Errors.Invalid($"typemeta: disclose path {Format(path)} names no claim of the payload"),
                };
            }
            n.Disclosed = true;
        }
        ValidateClaims(root, allDisclosures: true);
    }

    private static ClaimNode Node(object? value) => value switch
    {
        IReadOnlyDictionary<string, object?> obj => new ClaimNode { Value = obj, Fields = obj.ToDictionary(kv => kv.Key, kv => Node(kv.Value)) },
        List<object?> list => new ClaimNode { Value = list, Elements = list.Select(Node).ToList() },
        _ => new ClaimNode { Value = value },
    };

    private static string Format(IReadOnlyList<object?> path) => "[" + string.Join(",", path.Select(el => el switch
    {
        string s => JoseException.Quote(s),
        int i => i.ToString(CultureInfo.InvariantCulture),
        _ => "null",
    })) + "]";
}
