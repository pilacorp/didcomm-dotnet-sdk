using System.Collections;
using System.Runtime.ExceptionServices;
using System.Text.Json;
using System.Text.Json.Nodes;
using Newtonsoft.Json.Linq;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Util;

/// <summary>
/// Go lets a JSON document nest 10000 levels and its stacks grow to fit. A .NET thread has a fixed stack that a few
/// hundred levels of the recursive walks (JSON-LD, the model conversions, System.Text.Json and Newtonsoft on a tree)
/// fill, which ends the process. Work on a deep document therefore runs on a thread whose stack is sized from the
/// depth of the document; a shallow one runs where it is.
/// </summary>
internal static class DeepStack
{
    /// <summary>Levels a default stack walks with room to spare.</summary>
    private const int Shallow = 24;

    // The JSON-LD expansion and canonicalization, the heaviest walks, took between 2 and 8 KB for each level (a stack of
    // 8 KB per level held 10000, one of 2 KB did not); three times the larger is reserved. Only address space is
    // reserved: the pages are used as the walk goes down.
    private const long BytesPerLevel = 24 << 10;
    private const long MinBytes = 16 << 20;
    private const long MaxBytes = 1 << 30;

    [ThreadStatic] private static bool _onDeepStack;

    /// <summary>Runs <paramref name="work"/> on a stack that holds <paramref name="levels"/> nested levels.</summary>
    public static T Run<T>(int levels, Func<T> work)
    {
        if (_onDeepStack || levels <= Shallow) return work();
        T result = default!;
        ExceptionDispatchInfo? failure = null;
        var thread = new Thread(() =>
        {
            _onDeepStack = true;
            try { result = work(); }
            catch (Exception e) { failure = ExceptionDispatchInfo.Capture(e); }
        }, (int)Math.Clamp(MinBytes + levels * BytesPerLevel, MinBytes, MaxBytes));
        thread.Start();
        thread.Join();
        failure?.Throw();
        return result;
    }

    /// <summary>Runs <paramref name="work"/> on a stack sized for the nesting of <paramref name="model"/>.</summary>
    public static T For<T>(object? model, Func<T> work) => Run(Levels(model), work);

    /// <summary>Nesting of JSON text, 0 for text that is not JSON (it is refused where it is parsed).</summary>
    public static int JsonLevels(ReadOnlySpan<byte> json)
    {
        var reader = new Utf8JsonReader(json, new JsonReaderOptions { MaxDepth = GoShape.JsonLdMaxDepth + 1 });
        var deepest = 0;
        try
        {
            while (reader.Read()) deepest = Math.Max(deepest, reader.CurrentDepth);
        }
        catch (JsonException)
        {
        }
        return deepest;
    }

    /// <summary>
    /// Nesting of a tree of dictionaries, lists, Newtonsoft tokens and System.Text.Json nodes, counted without
    /// recursion. A cycle counts up to <c>100000</c> levels.
    /// </summary>
    public static int Levels(object? model)
    {
        var deepest = 0;
        var pending = new Stack<(object? Node, int Depth)>();
        pending.Push((model, 0));
        while (pending.TryPop(out var next))
        {
            var (node, depth) = next;
            if (node is JsonElement { ValueKind: JsonValueKind.Object or JsonValueKind.Array } element)
            {
                deepest = Math.Max(deepest, depth + JsonLevels(System.Text.Encoding.UTF8.GetBytes(element.GetRawText())));
                continue;
            }
            IEnumerable? children = node switch
            {
                JObject o => o.Properties().Select(p => (object?)p.Value),
                JContainer c => c.Children(),
                JsonObject o => o.Select(p => (object?)p.Value),
                JsonArray a => a,
                IDictionary map => map.Values,
                byte[] => null,
                IList list => list,
                _ => null,
            };
            if (children == null) continue;
            deepest = Math.Max(deepest, depth + 1);
            if (deepest >= 100_000) return deepest;
            foreach (var child in children) pending.Push((child, depth + 1));
        }
        return deepest;
    }
}
