using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json;
using Newtonsoft.Json.Linq;
using Pila.CredentialSdk.DidComm.Credential.Common.EcdsaSd;
using Pila.CredentialSdk.DidComm.Credential.Vc;
using Pila.CredentialSdk.DidComm.Credential.Common.Processor;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Crypto;

/// <summary>
/// Canonicalization utilities for JSON-LD documents using RDFC-1.0 algorithm.
/// </summary>
public static class Canonicalizer
{
    /// <summary>
    /// Canonicalizes a JSON document excluding the proof field using RDFC-1.0 algorithm.
    /// Returns the canonicalized N-Quads bytes ready for hashing/signing.
    /// </summary>
    /// <param name="document">The document to canonicalize</param>
    /// <returns>Canonicalized N-Quads as UTF-8 bytes</returns>
    /// <exception cref="ArgumentNullException">Thrown when document is null</exception>
    public static byte[] CanonicalizeWithoutProof(Dictionary<string, object?> document, bool legacyStringScalars = false)
    {
        ArgumentNullException.ThrowIfNull(document);

        var documentWithoutProof = RemoveProofField(document);
        if (legacyStringScalars)
        {
            return CanonicalizeDocument(documentWithoutProof, lossless: true);
        }

        // Go processor.Canonicalize: SafeMode (an undefined term fails instead of going unsigned), a dropped
        // @type/@id is refused, json-gold number literals, and an empty dataset is refused.
        var standardized = CredentialHelper.StandardizeToJsonLd(documentWithoutProof);
        return SdJsonLd.Canonicalize(SdJsonLd.ParseJson(
            DeepStack.For(standardized, () => JsonSerializer.Serialize(standardized, GoShape.DeepJsonLd))));
    }

    /// <summary>
    /// Go processor.CanonicalizeDocument, the legacy lenient form for anchored hashes: scalars are typed
    /// strings/booleans, SafeMode is off (undefined terms are dropped) and an empty result is accepted. The remote-context, term and blank-node bounds apply. The whole document,
    /// proof included, is canonicalized. Never use it to issue Data Integrity proofs. With <paramref name="lossless"/>
    /// (Go CanonicalizeDocumentLossless, what legacy hex and JsonWebSignature2020 sign and verify) SafeMode is on
    /// and a term no @context defines is an error instead of going unsigned; other bytes are the same.
    /// </summary>
    public static byte[] CanonicalizeDocument(Dictionary<string, object?> document, bool lossless = false)
    {
        ArgumentNullException.ThrowIfNull(document);
        var standardized = CredentialHelper.StandardizeToJsonLd(document, legacyStringScalars: true);
        var parsed = SdJsonLd.ParseJson(
            DeepStack.For(standardized, () => JsonSerializer.Serialize(standardized, GoShape.DeepJsonLd)));
        return ContextBudget.Guard("failed to normalize document", () =>
        {
            var expanded = JsonLdExpander.Expand(parsed, ContextBudget.NewContext(parsed, safeMode: lossless));
            var quads = JsonLdToRdf.Convert(expanded, strict: false);
            return Encoding.UTF8.GetBytes(string.Concat(BlankNodeWork.Normalize(quads).Lines));
        }, parsed);
    }

    /// <summary>
    /// Computes the SHA-256 digest of the canonicalized document.
    /// </summary>
    /// <param name="canonicalizedData">The canonicalized data to hash</param>
    /// <returns>SHA-256 hash bytes</returns>
    /// <exception cref="ArgumentNullException">Thrown when canonicalizedData is null</exception>
    public static byte[] ComputeDigest(byte[] canonicalizedData)
    {
        ArgumentNullException.ThrowIfNull(canonicalizedData);

        using var sha256 = System.Security.Cryptography.SHA256.Create();
        return sha256.ComputeHash(canonicalizedData);
    }

    private static Dictionary<string, object?> RemoveProofField(Dictionary<string, object?> document)
    {
        return document
            .Where(kvp => kvp.Key != "proof")
            .ToDictionary(kvp => kvp.Key, kvp => kvp.Value);
    }
}
