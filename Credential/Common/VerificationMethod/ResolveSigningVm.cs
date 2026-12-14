using System.Globalization;
using System.Text.RegularExpressions;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;

namespace Pila.CredentialSdk.DidComm.Credential.Common.VerificationMethod;

public interface IDidDocumentResolver
{
    DidDocument ResolveDocument(string did);

    /// <summary>
    /// The cancellable form (Go's resolver takes a context). A resolver that does no I/O needs only the other one.
    /// </summary>
    DidDocument ResolveDocument(string did, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ResolveDocument(did);
    }
}

public sealed class MemoryDidDocumentResolver : IDidDocumentResolver
{
    private readonly DidDocument _doc;

    public MemoryDidDocumentResolver(DidDocument doc) => _doc = doc;

    public DidDocument ResolveDocument(string did) => _doc;
}

public sealed class SigningVm
{
    public required VerificationMethodEntry Vm { get; init; }
    public required string Url { get; init; }
}

public static class ResolveSigningVm
{
    public static string NormalizeVerificationMethodUrl(string did, string kid)
    {
        if (string.IsNullOrEmpty(kid)) return "";
        if (kid.StartsWith("did:", StringComparison.Ordinal)) return kid;
        if (kid.StartsWith('#')) return did + kid;
        return did + "#" + kid;
    }

    public static SigningVm Resolve(string did, string purpose, string pinnedKid, IDidDocumentResolver? resolver)
    {
        if (resolver == null) throw new InvalidOperationException("document resolver is not configured");
        var url = NormalizeVerificationMethodUrl(did, pinnedKid);
        var vmDid = DidFromVmUrl(url);
        if (string.IsNullOrEmpty(vmDid)) vmDid = did;
        var doc = resolver.ResolveDocument(vmDid);
        var vm = string.IsNullOrEmpty(pinnedKid)
            ? SelectDefaultSigningVm(doc, purpose)
            : FindVerificationMethod(doc, url);

        // Signing refuses any revoked method, whatever the date. As Go, a hard reason without a "revoked" time is not
        // looked at here; every verifier rejects what such a key signs.
        if (vm.Revoked != null)
        {
            throw new InvalidOperationException(
                $"verification method '{vm.Id}' was revoked at {Rfc3339.FormatUtcSeconds(Rfc3339.Parse(vm.Revoked))}");
        }
        EnsureVmAuthorizedForPurpose(doc, vm.Id, purpose);
        return new SigningVm { Vm = vm, Url = vm.Id };
    }

    public static VerificationMethodEntry SelectLatestActiveVmForPurpose(DidDocument doc, string purpose) =>
        SelectLatestActiveVm(doc, purpose, null)
        ?? throw new InvalidOperationException($"no active verification method for purpose '{purpose}' on DID '{doc.Id}'");

    /// <summary>As <see cref="SelectLatestActiveVmForPurpose"/>, among the methods holding a key of <paramref name="kind"/>.</summary>
    public static VerificationMethodEntry SelectLatestActiveVmForKey(DidDocument doc, string purpose, VerificationMethodKeyKind kind) =>
        SelectLatestActiveVm(doc, purpose, kind)
        ?? throw new InvalidOperationException(
            $"no active {kind} verification method for purpose '{purpose}' on DID '{doc.Id}'");

    /// <summary>
    /// The method <paramref name="kid"/> names (full URL, "#key-1" or "key-1"), revoked or not and with no purpose
    /// check; the latest active one for <paramref name="purpose"/> when kid is empty.
    /// </summary>
    public static VerificationMethodEntry SelectVmForPurpose(DidDocument doc, string purpose, string kid)
    {
        ArgumentNullException.ThrowIfNull(doc);
        return string.IsNullOrEmpty(kid)
            ? SelectLatestActiveVmForPurpose(doc, purpose)
            : FindVerificationMethod(doc, NormalizeVerificationMethodUrl(doc.Id, kid));
    }

    /// <summary>The id of the latest active method of <paramref name="kind"/> in the DID's document.</summary>
    public static string ResolveVerificationMethodUrlForKey(
        string did, string purpose, VerificationMethodKeyKind kind, IDidDocumentResolver? resolver)
    {
        if (resolver == null) throw new InvalidOperationException("document resolver is not configured");
        return SelectLatestActiveVmForKey(resolver.ResolveDocument(did), purpose, kind).Id;
    }

    /// <summary>The DID before the first '#'. Refuses a URL with no '#' or one that is not a "did:" URL.</summary>
    public static string DidFromVerificationMethodUrl(string verificationMethodUrl)
    {
        var i = verificationMethodUrl?.IndexOf('#') ?? -1;
        if (i <= 0 || !verificationMethodUrl!.StartsWith("did:", StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                $"invalid verification method URL, could not extract DID: {verificationMethodUrl}");
        }
        return verificationMethodUrl[..i];
    }

    // Highest "#key-N" wins, ties go to the larger id, so document order does not matter.
    private static VerificationMethodEntry? SelectLatestActiveVm(DidDocument doc, string purpose, VerificationMethodKeyKind? kind)
    {
        ArgumentNullException.ThrowIfNull(doc);
        var purposeArr = PurposeArray(doc, purpose);
        if (purposeArr.Count == 0)
        {
            throw new InvalidOperationException($"no verification methods listed for purpose '{purpose}' on DID '{doc.Id}'");
        }
        VerificationMethodEntry? best = null;
        var bestN = -1L;
        foreach (var vm in doc.VerificationMethod ?? [])
        {
            if (vm.Revoked != null) continue;
            if (!IdInPurposeArray(vm.Id, doc.Id, purposeArr)) continue;
            if (kind != null && VerificationMethodKeyKindExtensions.FromEntry(vm) != kind) continue;
            var n = SequentialFragment(vm.Id, doc.Id);
            if (n > bestN || (n == bestN && best != null && string.CompareOrdinal(vm.Id, best.Id) > 0))
            {
                bestN = n;
                best = vm;
            }
        }
        return best;
    }

    public static VerificationMethodEntry SelectDefaultSigningVm(DidDocument doc, string purpose)
    {
        ArgumentNullException.ThrowIfNull(doc);
        if (doc.VerificationMethod?.Count == 1) return doc.VerificationMethod[0];
        return SelectLatestActiveVmForPurpose(doc, purpose);
    }

    public static void EnsureVmAuthorizedForPurpose(DidDocument doc, string vmId, string purpose)
    {
        ArgumentNullException.ThrowIfNull(doc);
        var arr = PurposeArray(doc, purpose);
        if (!IdInPurposeArray(vmId, doc.Id, arr))
        {
            throw new InvalidOperationException(
                $"verification method '{vmId}' is not granted purpose '{purpose}' on DID '{doc.Id}'");
        }
    }

    private static List<string> PurposeArray(DidDocument doc, string purpose)
    {
        return purpose switch
        {
            "authentication" => doc.Authentication ?? [],
            "assertionMethod" => doc.AssertionMethod ?? [],
            _ => throw new InvalidOperationException($"unsupported purpose '{purpose}'")
        };
    }

    private static bool IdInPurposeArray(string vmId, string did, List<string> arr)
    {
        var frag = vmId.StartsWith(did + "#", StringComparison.Ordinal) ? vmId[did.Length..] : vmId;
        return arr.Any(r => r == vmId || r == frag);
    }

    // Go reads N with Sscanf("%d"): leading blanks and a sign are taken, trailing text is ignored, else 0.
    private static long SequentialFragment(string vmId, string did)
    {
        var prefix = did + "#key-";
        if (!vmId.StartsWith(prefix, StringComparison.Ordinal)) return 0;
        var m = Regex.Match(vmId[prefix.Length..], "^[ \\t]*([+-]?[0-9]+)");
        return m.Success && long.TryParse(m.Groups[1].Value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var n)
            ? n
            : 0;
    }

    /// <summary>Exact id match.</summary>
    public static VerificationMethodEntry FindVerificationMethod(DidDocument doc, string vmUrl)
    {
        if (doc == null) throw new InvalidOperationException("did document is nil");
        if (string.IsNullOrEmpty(vmUrl)) throw new InvalidOperationException("verification method is empty");
        foreach (var vm in doc.VerificationMethod ?? [])
        {
            if (vm.Id == vmUrl) return vm;
        }
        throw new InvalidOperationException($"verification method '{vmUrl}' not found in DID '{doc.Id}' document");
    }

    private static string DidFromVmUrl(string url)
    {
        if (!url.StartsWith("did:", StringComparison.Ordinal)) return "";
        var i = url.IndexOf('#');
        return i > 0 ? url[..i] : url;
    }
}
