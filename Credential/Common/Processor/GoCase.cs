using System.Text;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Processor;

internal static class GoCase
{
    /// <summary>
    /// Go strings.ToLower: each code point through unicode.ToLower. .NET's invariant lower case is the same table but
    /// keeps U+0130 (İ), which Go maps to "i".
    /// </summary>
    public static string Lower(string s) => s.ToLowerInvariant().Replace('İ', 'i');
}
