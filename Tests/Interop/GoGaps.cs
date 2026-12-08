using System.Text.Json;

namespace Pila.CredentialSdk.DidComm.Tests;

/// <summary>Expected values produced by go-credential-sdk v1.14.1.</summary>
internal static class GoGaps
{
    private static readonly JsonDocument Fixtures = JsonDocument.Parse(
        File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Interop", "Fixtures", "go_gaps.json")));

    public static JsonElement Item(string name) => Fixtures.RootElement.GetProperty(name);
}
