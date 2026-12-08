# Go credential-sdk parity (.NET)

Reference: `go-credential-sdk` **v1.14.1** and its parity documents. Per-case results are in [`parity/`](parity/),
one line per case ID. Check a review item against those tables before reopening it.

| # | Module | Same | Differs | Unverified | N/A |
|---|--------|-----:|--------:|-----------:|----:|
| 1 | Verifiable Credentials | 258 | 0 | 2 | 4 |
| 2 | Verifiable Presentations | 180 | 1 | 1 | 0 |
| 3 | Common support | 205 | 0 | 0 | 4 |
| 4 | Proofs and canonicalization | 272 | 7 | 0 | 2 |
| 5 | jose | 185 | 0 | 7 | 0 |
| 6 | digitalcredential (SD-JWT VC) | 330 | 0 | 17 | 3 |
| 7 | DID v1 | 34 | 0 | 0 | 2 |
| 8 | DID v2 | 191 | 1 | 0 | 0 |
| 9 | DIDComm | 21 | 1 | 0 | 0 |
| 10 | On-chain VC verification | 55 | 0 | 0 | 1 |
| 11 | VC batch anchoring | 39 | 0 | 0 | 0 |
| | **Total** | **1770** | **10** | **27** | **16** |

## How far "same" can be trusted

A second pass fed the same inputs to Go and .NET. It compared 385 of 394 behaviour cases in modules 1-2, most of
modules 5-6 and 285 of 287 in modules 7-11. In modules 3 and 4 it compared 146 of 209 and 172 of 281 IDs; the rest
of those two rest only on .NET tests written while porting. That pass found real divergences behind earlier "same"
marks, so treat an uncompared row as likely rather than proven. RPC code ran against local stubs and anvil, never a
live node.

## Differs

Waiting for an owner decision: matching the reference exactly would bring back a known weakness.

| ID | The reference expects | .NET does |
|----|------------------------|-----------|
| DI-148, 149, 152, 156, 160 | A JSON pointer without a leading `/` can select the whole document | Refuses it (Go #190, newer than v1.14.1) |
| D2-084 | A soft-revoked key cannot be raised to `keyCompromise` | Allows it (Go #184) |
| DI-231 | A schema reference from the credential may read a local file | http(s) only, non-public addresses refused |
| DI-105 | JwtProof2020 does not compare the token with the document | Binds them (the reference says not to copy this) |
| DM-005 | A private key reducing to zero gives an all-zero shared secret | Errors |
| VP-155 | The default DID resolver reaches private and loopback hosts | Refuses them (required by a PR #6 security review) |

Related rows left unverified for the same reason: VC-033, VC-049, VP-010 (the default resolver cannot reach a local
test stub).

## Unverified

Mostly cache budgets, timing, concurrency, cancellation and error texts, which a differential run cannot easily
exercise (see the JO- and DC- rows).

## Stricter than Go inside "same" rows

- JWT, SD-JWT and JWK base64url refuse CR/LF and non-zero trailing bits.
- The issuer must have signed at least one proof of a JSON-LD credential, and the holder one of a presentation
  (Go checks neither). This refuses W3C vectors whose issuer is an `https` URL signed by a `did:key`.
- A status response without `data` is an error, not "not revoked".
- A few inputs are refused: JSON nested deeper than 64 in some paths, lone surrogates, a schema with `"allOf": []`.
- Where Go panics or exits, .NET returns an error.

## Problems found in Go itself

- **Signature bypass (reproduced on v1.14.1 and main `6e9fde1`):** add `{"role":"_:x"}` to `@context` of a signed
  JSON-LD credential, then add `"role":"admin"` to the subject: it still verifies. .NET refuses it.
- JSON-LD issuer and holder are not bound to the signer; JwtProof2020 is not bound to the document.
- A `@json` array claim is signed as a fixed error string; errors inside `@set`/`@list` are swallowed, so that data
  is unsigned. A huge `iat` gets past key revocation.
- An ecdsa-sd derived proof can fail Go's own verification (backslash escapes, interchangeable blank nodes).
- The default DID resolver and status client have no private-address guard.
- On the shipped DIDRegistry bytecode, a DID-signed `setDocumentHash` reverts with Go's transaction and ours.

## Other open decisions

- `CredentialRegistry` with no trusted address believes any emitter, as in Go. Require an opt-in instead?
- JSON-LD presentation verification does not require `proofPurpose: authentication`, as in Go.
