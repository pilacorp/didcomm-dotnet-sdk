using System.Text;
using Newtonsoft.Json.Linq;
using Pila.CredentialSdk.DidComm.Credential.Common.Crypto;
using Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Common.Processor;

/// <summary>
/// 40 documents canonicalized by go-credential-sdk ("new" = processor.Canonicalize, "legacy" = CanonicalizeDocument);
/// the fixture is the one the TypeScript SDK uses. A v2 JSON-LD VP with an embedded VC (or a JWT string) must
/// give Go's bytes: json-gold ignores the @graph container of verifiableCredential, whose scoped context is null.
/// </summary>
public class GoCanonicalizeCasesTests
{
    // The VP cases this fix is about. The other documents of the fixture (numbers, IRI escaping, sort order of
    // non-BMP characters, @import; the v1 context is not bundled) exercise other canonicalization differences and are tracked separately.
    private static readonly HashSet<string> VpCases = new()
    {
        "vc with id", "vc without id", "two vcs", "vc with proof", "jwt string", "mixed",
    };

    [Fact]
    public void VpWithEmbeddedVc_MatchesGo()
    {
        var root = (JObject)SdJsonLd.ParseJson(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", "go-canonicalize-cases.json")));
        var diffs = new List<string>();
        foreach (var c in (JArray)root["cases"]!)
        {
            var name = (string)c["name"]!;
            if (!VpCases.Contains(name)) continue;
            var doc = (JObject)c["doc"]!;
            var wantNew = (string)c["new"]!;
            try
            {
                if (wantNew.StartsWith("ERR"))
                {
                    Assert.ThrowsAny<Exception>(() => SdJsonLd.Canonicalize(doc.DeepClone()));
                }
                else
                {
                    var got = Encoding.UTF8.GetString(SdJsonLd.Canonicalize(doc.DeepClone()));
                    if (got != wantNew) diffs.Add($"{name} [new]");
                }
            }
            catch (Exception e)
            {
                diffs.Add($"{name} [new] threw {e.GetType().Name}: {e.Message}");
            }
        }
        Assert.Empty(diffs);
    }
}
