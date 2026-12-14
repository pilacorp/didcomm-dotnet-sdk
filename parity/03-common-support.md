# 3. Common support: .NET parity

Deliberate differences outside the listed cases: base64url in JWTs, SD-JWTs and status lists is read as Go reads it
(Util.RawUrlDecode: non-zero trailing bits and CR/LF are accepted); a JSON-LD document (a JSON credential or presentation, JsonMap, the processor
operations) nests up to 10000 levels as Go does, on a thread whose stack is sized for it (DeepStack; GoDeepJsonLdTests),
and one level more is refused as Go refuses it; any other JSON (a JWT or SD-JWT payload, a DID document, a status list, a
schema) nests up to 256 levels where Go allows 10000, and past that is refused as "nesting too deep" (a lone surrogate reads as U+FFFD,
as Go); an iat too large for a Go time (which Go reads as before any revocation) is rejected; signing refuses a
keyCompromise method that has no "revoked" time. Network fetches default to Go's behaviour: the HTTP resolver and the
status client use allowPrivateHosts = true (any host, loopback and private ones included), follow redirects as Go's
http.Client, and read a body without a size cap (set MaxResponseBytes / MaxListBytes, and
CredentialSchemaValidator.MaxSchemaBytes for schemas, to have one; schemas also have no timeout). Strictness is opt-in:
allowPrivateHosts: false dials public addresses only, on every connection and redirect, without the environment proxy,
and refuses a caller's client that follows redirects on its own. Go's empty-array-becomes-null in SD-JWT
reconstruction is mirrored.

CM-A01 | ✅ same | SdJwtParityTests.Build_DisclosureShapes, Decoys; Common/SdJwt (Go verified .NET output); audit: compared with Go
CM-A02 | ✅ same | SdJwtParityTests.IsSdJwt, Parse_Variants; audit: compared with Go
CM-A03 | ✅ same | SdJwtParityTests.Parse_Variants; verify34: compared with Go
CM-A04 | ✅ same | SdJwtParityTests.Reconstruct_GoIssuedPayload_MatchesGo; audit: compared with Go
CM-A05 | ✅ same | constants and TargetKind in SdJwt.cs; audit: compared with Go
CM-A06 | ✅ same | Jwt.JwtSigner.SignString; SignerProviderTests.JwtSignString_TrimsTheRecoveryByte; verify34: compared with Go
CM-A07 | ✅ same | Jwt.SigningKey.Resolve/Accept; JwtParityTests.SigningKey_Resolve_ThenSameTokenBytesAsGo; verify34: compared with Go
CM-A08 | ✅ same | Jwt.JwtVerifier.Verify; JwtParityTests.Verify_GoTokens; audit: compared with Go
CM-A09 | ✅ same | AlgES256K/AlgES256/AlgForKeyKind/VerifyEcdsa; Go ES256K.Sign is covered by Signers.DefaultProvider; audit: compared with Go
CM-A10 | ✅ same | Signers.ISignerProvider, IAlgorithmProvider, SignerProvider.AlgorithmOf; verify34: compared with Go
CM-A11 | ✅ same | Signers.DefaultProvider; SignerProviderTests.Default_SignsTheSameBytesAsGo; audit: compared with Go
CM-A12 | ✅ same | Signers.P256Provider (ECDsa ctor, FromHex, FromFunc, PublicKey, NormalizeLowS); audit: compared with Go; P-256 private key hex strips only a lowercase 0x, as Go TrimPrefix: ReviewRound3Tests.P256Signer_StripsOnlyLowercase0x
CM-A13 | ✅ same | Signers.RsaProvider; Go verified all six algs; verify34: compared with Go
CM-A14 | ✅ same | DidDocument, VerificationMethodEntry, Jwk (n/e added), DidDocument.Parse; audit: compared with Go
CM-A15 | ✅ same | IDidDocumentResolver.ResolveDocument(did, CancellationToken); ResolverCancellationTests; verify34: HTTP resolver and WithHTTPClient compared with Go
CM-A16 | ✅ same | StaticDidResolver, VerificationMethodBuilder; KeyAndVmParityTests.Builders_MatchGo; verify34: compared with Go
CM-A17 | ✅ same | VerificationMethodKeyKindExtensions.FromEntry (VMIsX = compare the kind); audit: compared with Go
CM-A18 | ✅ same | ResolveSigningVm.Select*, EnsureVmAuthorizedForPurpose; audit: compared with Go
CM-A19 | ✅ same | ResolveSigningVm.Resolve/ResolveVerificationMethodUrlForKey/Normalize/DidFrom/Find; audit: compared with Go
CM-A20 | ✅ same | RevocationReasons; audit: compared with Go
CM-A21 | ✅ same | VerificationMethodMaterial; audit: compared with Go
CM-A22 | ✅ same | Multikey (+ Util.Multibase); KeyAndVmParityTests.Multikeys_MatchGo; audit: compared with Go
CM-A23 | ✅ same | StatusListClient; Verify34Tests (MaxResponseBytes, MaxListBytes, RequireData; no size cap by default, as Go); verify34: compared with Go
CM-A24 | ✅ same | StatusListCredential* models; StatusGzipProofParityTests.StatusList_Fetch; verify34: compared with Go
CM-A25 | ✅ same | Dto.Proof.FromMap/ToMap/Domains; StatusGzipProofParityTests.Proof_*; audit: compared with Go
CM-A26 | ✅ same | Compression.Gzip: compressed bytes are Go 1.26 compress/gzip's (a port of compress/flate, GoFlateTests.Compression_IsByteForByteGo: 250 inputs, levels 2-9, up to 17 MB); the reader walks members as Go (GoFlateTests.GzipReader_DecidesAsGo: 3382 flips, cuts and suffixes; GzipReader_IgnoresReservedFlagBits: FLG bits 0 and 5-7 are ignored, all 256 flag values compared with Go main), so bytes after the last member and reserved header flags decide as in Go; both directions with Go; verify34: compared with Go
CM-A27 | ✅ same | Util.TimeWrapper; Verify34Tests.TimeWrapper_* (deprecated aliases not ported); verify34: compared with Go
CM-A28 | ✅ same | Util.SerializeTypes/SerializeContexts/MapSlice, Dto.Proof.SerializeProofs; verify34: compared with Go
CM-A29 | ✅ same | GoJsonMapTests.CustomFieldHelpers_BehaveAsGo, ObjectHelpers_BehaveAsGo (expectations from Go v1.14.1); Util class; verify34: compared with Go
CM-001 | ✅ same | SdJwtParityTests.Build_DisclosureShapes, Build_PathSpacingParentChildOrderAndAlgorithms; audit: compared with Go
CM-002 | ✅ same | SdJwtParityTests.Build_DisclosureShapes, Build_PathSpacingParentChildOrderAndAlgorithms; audit: compared with Go
CM-003 | ✅ same | SdJwtParityTests.Build_DisclosureShapes, Build_PathSpacingParentChildOrderAndAlgorithms; audit: compared with Go
CM-004 | ✅ same | SdJwtParityTests.Build_DisclosureShapes, Build_PathSpacingParentChildOrderAndAlgorithms; audit: compared with Go
CM-005 | ✅ same | SdJwtParityTests.Build_DisclosureShapes, Build_PathSpacingParentChildOrderAndAlgorithms; audit: compared with Go
CM-006 | ✅ same | SdJwtParityTests.Build_PathSpacingParentChildOrderAndAlgorithms, Build_RejectsBadPaths; audit: compared with Go
CM-007 | ✅ same | SdJwtParityTests.Build_PathSpacingParentChildOrderAndAlgorithms, Build_RejectsBadPaths; audit: compared with Go
CM-008 | ✅ same | SdJwtParityTests.Build_PathSpacingParentChildOrderAndAlgorithms, Build_RejectsBadPaths; audit: compared with Go
CM-009 | ✅ same | SdJwtParityTests.Build_RejectsBadPaths; audit: compared with Go
CM-010 | ✅ same | SdJwtParityTests.Build_RejectsBadPaths; audit: compared with Go
CM-011 | ✅ same | SdJwtParityTests.Build_RejectsBadPaths; audit: compared with Go
CM-012 | ✅ same | SdJwtParityTests.Build_PathSpacingParentChildOrderAndAlgorithms; audit: compared with Go
CM-013 | ✅ same | SdJwtParityTests.Build_DisclosureShapes; audit: compared with Go
CM-014 | ✅ same | SdJwtParityTests.Build_AcceptsJsonElementValues_AndDoesNotMutateInput; verify34: compared with Go; a parsed -0 and numbers above 2^63 print as Go float64 / uint64: ReviewRound3Tests.ParsedCredential_NumbersAreGoFloat64, ContentsBuiltFromIntegers_StayExact
CM-015 | ✅ same | SdJwtParityTests.Build_PathSpacingParentChildOrderAndAlgorithms; audit: compared with Go
CM-016 | ✅ same | SdJwtParityTests.Build_PathSpacingParentChildOrderAndAlgorithms; audit: compared with Go
CM-017 | ✅ same | SdJwtParityTests.Build_ShuffleAndArrayDecoys, Reconstruct_GoIssuedPayload_MatchesGo; audit: compared with Go
CM-018 | ✅ same | SdJwtParityTests.Build_DisclosureShapes; verify34: compared with Go
CM-019 | ✅ same | SdJwtParityTests.Build_ShuffleAndArrayDecoys; verify34: compared with Go
CM-020 | ✅ same | SdJwtParityTests.Decoys, Build_ShuffleAndArrayDecoys; audit: compared with Go
CM-021 | ✅ same | SdJwtParityTests.Decoys, Build_ShuffleAndArrayDecoys; audit: compared with Go
CM-022 | ✅ same | SdJwtParityTests.Decoys, Build_ShuffleAndArrayDecoys; audit: compared with Go
CM-023 | ✅ same | SdJwtParityTests.Decoys, Build_ShuffleAndArrayDecoys; audit: compared with Go
CM-024 | ✅ same | SdJwtParityTests.Decoys, Build_ShuffleAndArrayDecoys; verify34: compared with Go
CM-025 | ✅ same | SdJwtParityTests.Decoys, Build_ShuffleAndArrayDecoys; audit: compared with Go
CM-026 | ✅ same | SdJwtParityTests.Decoys, Build_ShuffleAndArrayDecoys; audit: compared with Go
CM-027 | ✅ same | SdJwtParityTests.Decoys, Build_ShuffleAndArrayDecoys; audit: compared with Go
CM-028 | ✅ same | SdJwtParityTests.IsSdJwt; audit: compared with Go
CM-029 | ✅ same | SdJwtParityTests.Parse_Variants; audit: compared with Go
CM-030 | ✅ same | SdJwtParityTests.Parse_Variants; audit: compared with Go
CM-031 | ✅ same | SdJwtParityTests.Parse_Variants; audit: compared with Go
CM-032 | ✅ same | SdJwtParityTests.Parse_Variants; audit: compared with Go
CM-033 | ✅ same | SdJwtParityTests.Parse_Variants; audit: compared with Go
CM-034 | ✅ same | SdJwtParityTests.Parse_Variants; verify34: compared with Go
CM-035 | ✅ same | SdJwtParityTests.Build_DisclosureShapes; audit: compared with Go
CM-036 | ✅ same | SdJwtParityTests.Disclosure_BadShapes, Reconstruct_Rejections; audit: compared with Go
CM-037 | ✅ same | SdJwtParityTests.Reconstruct_GoIssuedPayload_MatchesGo; audit: compared with Go
CM-038 | ✅ same | SdJwtParityTests.Reconstruct_Rejections (payloads without _sd_alg matched by sha-256 digests); audit: compared with Go
CM-039 | ✅ same | SdJwtParityTests.Reconstruct_Rejections; audit: compared with Go
CM-040 | ✅ same | SdJwtParityTests.Reconstruct_Rejections; audit: compared with Go
CM-041 | ✅ same | SdJwtParityTests.Reconstruct_WithheldDisclosures; audit: compared with Go
CM-042 | ✅ same | SdJwtParityTests.Reconstruct_WithheldDisclosures; audit: compared with Go
CM-043 | ✅ same | SdJwtParityTests.Reconstruct_Rejections; audit: compared with Go
CM-044 | ✅ same | SdJwtParityTests.Reconstruct_Rejections; audit: compared with Go
CM-045 | ✅ same | SdJwtParityTests.Reconstruct_Rejections; audit: compared with Go
CM-046 | ✅ same | SdJwtParityTests.Reconstruct_Rejections; audit: compared with Go
CM-047 | ✅ same | SdJwtParityTests.Reconstruct_Rejections; audit: compared with Go
CM-048 | ✅ same | SdJwtParityTests.Reconstruct_Rejections; audit: compared with Go
CM-049 | ✅ same | SdJwtParityTests.Reconstruct_Rejections; audit: compared with Go
CM-050 | ✅ same | SdJwtParityTests.Reconstruct_Rejections; audit: compared with Go
CM-051 | ✅ same | SdJwtParityTests.Reconstruct_Rejections; audit: compared with Go
CM-052 | ✅ same | SdJwtParityTests.Reconstruct_Rejections; audit: compared with Go
CM-053 | ✅ same | SdJwtParityTests.Reconstruct_Rejections; audit: compared with Go
CM-054 | ✅ same | SignerProviderTests.JwtSignString_TrimsTheRecoveryByte; verify34: compared with Go
CM-055 | ✅ same | SignerProviderTests.JwtSignString_TrimsTheRecoveryByte; verify34: compared with Go
CM-056 | ✅ same | SignerProviderTests.JwtSignString_TrimsTheRecoveryByte; verify34: compared with Go
CM-057 | ✅ same | SignerProviderTests.SigningKey_Accept; verify34: compared with Go
CM-058 | ✅ same | SignerProviderTests.SigningKey_Accept; verify34: compared with Go
CM-059 | ✅ same | SignerProviderTests.SigningKey_Accept; verify34: compared with Go
CM-060 | ✅ same | SignerProviderTests.SigningKey_Accept; verify34: compared with Go
CM-061 | ✅ same | SignerProviderTests.SigningKey_Accept; verify34: compared with Go
CM-062 | ✅ same | JwtParityTests.SigningKey_Resolve_ThenSameTokenBytesAsGo; audit: compared with Go
CM-063 | ✅ same | no ES256K object; DefaultProvider and EcdsaSigner refuse bad hex and any key that is not 32 bytes (Verify34Tests); EcdsaSigner takes "0x", which Go ES256K.Sign does not; verify34: compared with Go
CM-064 | ✅ same | JwtParityTests.Verify_HeaderRules; audit: compared with Go
CM-065 | ✅ same | JwtParityTests.Verify_HeaderRules; audit: compared with Go
CM-066 | ✅ same | JwtParityTests.Verify_HeaderRules; audit: compared with Go
CM-067 | ✅ same | JwtParityTests.Verify_HeaderRules; audit: compared with Go
CM-068 | ✅ same | JwtParityTests.Verify_HeaderRules; audit: compared with Go
CM-069 | ✅ same | JwtParityTests.Verify_HeaderRules; audit: compared with Go
CM-070 | ✅ same | JwtParityTests.Verify_HighSAccepted_OtherLengthsRejected; audit: compared with Go
CM-071 | ✅ same | JwtParityTests.Verify_HighSAccepted_OtherLengthsRejected; audit: compared with Go
CM-072 | ✅ same | JwtParityTests.Verify_HeaderRules; audit: compared with Go
CM-073 | ✅ same | JwtParityTests.Verify_ProofPurpose; audit: compared with Go
CM-074 | ✅ same | JwtParityTests.Verify_ProofPurpose; audit: compared with Go
CM-075 | ✅ same | JwtParityTests.Verify_ProofPurpose; audit: compared with Go
CM-076 | ✅ same | JwtParityTests.Verify_ProofPurpose; audit: compared with Go
CM-077 | ✅ same | JwtParityTests.Verify_ProofPurpose; audit: compared with Go
CM-078 | ✅ same | JwtParityTests.Verify_ProofPurpose; audit: compared with Go
CM-079 | ✅ same | JwtParityTests.Verify_ProofPurpose; audit: compared with Go
CM-080 | ✅ same | JwtParityTests.Verify_ProofPurpose; audit: compared with Go
CM-081 | ✅ same | JwtParityTests.Verify_Signer; audit: compared with Go
CM-082 | ✅ same | JwtParityTests.Verify_Signer; audit: compared with Go
CM-083 | ✅ same | JwtParityTests.Verify_Signer; audit: compared with Go
CM-084 | ✅ same | JwtParityTests.Verify_Signer; audit: compared with Go
CM-085 | ✅ same | JwtParityTests.Verify_Signer; audit: compared with Go
CM-086 | ✅ same | JwtParityTests.Verify_Signer, Verify_CaseVariantSignerKey_Rejected; audit: compared with Go
CM-087 | ✅ same | JwtParityTests.Verify_Signer, Verify_CaseVariantSignerKey_Rejected; audit: compared with Go
CM-088 | ✅ same | JwtParityTests.Verify_RevocationAndPurpose, JwtVerifierTests.FractionalAndNullIat_AreAccepted; audit: compared with Go
CM-089 | ✅ same | JwtParityTests.Verify_RevocationAndPurpose; audit: compared with Go
CM-090 | ✅ same | JwtParityTests.CheckTimeClaims (a claim past int64 is refused, as Go on amd64; Go on arm64 saturates a huge nbf); verify34: compared with Go
CM-091 | ✅ same | JwtParityTests.Verify_RevocationAndPurpose; audit: compared with Go
CM-092 | ✅ same | JwtParityTests.Verify_RevocationAndPurpose; audit: compared with Go
CM-093 | ✅ same | JwtParityTests.Verify_RevocationAndPurpose; audit: compared with Go
CM-094 | ✅ same | JwtParityTests.Verify_RevocationAndPurpose; audit: compared with Go
CM-095 | ✅ same | JwtParityTests.Verify_RevocationAndPurpose; audit: compared with Go
CM-096 | ✅ same | JwtParityTests.CheckTimeClaims (Jwt.JwtClaims; VC/VP must call it); verify34: compared with Go
CM-097 | ✅ same | SignerProviderTests.Default_*; audit: compared with Go
CM-098 | ✅ same | SignerProviderTests.Default_*; audit: compared with Go
CM-099 | ✅ same | SignerProviderTests.Default_*; audit: compared with Go
CM-100 | ✅ same | SignerProviderTests.P256_FromHexAndFromKeyObject_AreLowSAndVerify; verify34: compared with Go
CM-101 | ✅ same | SignerProviderTests.NormalizeLowS_MatchesGoTable; verify34: compared with Go
CM-102 | ✅ same | govec: Go jose jws.Verify accepted tokens from both P256Provider forms; verify34: compared with Go
CM-103 | ✅ same | SignerProviderTests.P256_ShortScalarIsPadded_BadKeysRefused; verify34: compared with Go
CM-104 | ✅ same | SignerProviderTests.P256_ShortScalarIsPadded_BadKeysRefused; audit: compared with Go
CM-105 | ✅ same | SignerProviderTests.P256_ShortScalarIsPadded_BadKeysRefused; audit: compared with Go
CM-106 | ✅ same | SignerProviderTests.P256_Callback_PassesOutputThrough; verify34: compared with Go
CM-107 | ✅ same | SignerProviderTests.Rsa_DefaultAndErrors; verify34: compared with Go
CM-108 | ✅ same | SignerProviderTests.Rsa_SignsThePreHashedDigest; Go verified all six; verify34: compared with Go
CM-109 | ✅ same | SignerProviderTests.Rsa_DefaultAndErrors; verify34: compared with Go
CM-110 | ✅ same | SignerProviderTests.Rsa_DefaultAndErrors; verify34: compared with Go
CM-111 | ✅ same | SignerProviderTests.Default_RefusesAShortDigest_AndDeclaresNoAlgorithm, P256_*; verify34: compared with Go
CM-112 | ✅ same | HttpResolver_PathAndBody, Verify34Tests.DidResolver_FetchesAsGosHttpClient: redirects, gzip, no size cap, base + "/" as written, userinfo as Basic authorization (StrictTransportTests for the opt-in guard). Private hosts are reachable by default, as Go; a DID that is "." or ".." is requested as written, not collapsed into the base path (HttpResolver_DotSegmentDidIsRequestedAsWritten, compared with Go main); verify34: compared with Go
CM-113 | ✅ same | KeyAndVmParityTests.HttpResolver_Rejects, HttpResolver_PathAndBody; verify34: compared with Go
CM-114 | ✅ same | KeyAndVmParityTests.HttpResolver_ClientOverride_AndNullMembers; verify34: compared with Go
CM-115 | ✅ same | KeyAndVmParityTests.StaticResolver; audit: compared with Go
CM-116 | ✅ same | KeyAndVmParityTests.StaticResolver; verify34: compared with Go
CM-117 | ✅ same | KeyAndVmParityTests.StaticResolver; verify34: compared with Go
CM-118 | ✅ same | KeyAndVmParityTests.StaticResolver; verify34: compared with Go
CM-119 | ✅ same | KeyAndVmParityTests.Builders_MatchGo; verify34: compared with Go
CM-120 | ✅ same | KeyAndVmParityTests.Builders_MatchGo; verify34: compared with Go
CM-121 | ✅ same | KeyAndVmParityTests.Builders_MatchGo; verify34: compared with Go
CM-122 | ✅ same | KeyAndVmParityTests.Builders_MatchGo; verify34: compared with Go
CM-123 | ✅ same | ResolveSigningVmTests.NormalizeVerificationMethodUrl; audit: compared with Go
CM-124 | ✅ same | KeyAndVmParityTests.Selection; audit: compared with Go
CM-125 | ✅ same | KeyAndVmParityTests.Selection; audit: compared with Go
CM-126 | ✅ same | KeyAndVmParityTests.Selection_RevokedAndPurposeLists; audit: compared with Go
CM-127 | ✅ same | KeyAndVmParityTests.SelectLatest_MatchesGo, Selection; audit: compared with Go
CM-128 | ✅ same | KeyAndVmParityTests.Selection_RevokedAndPurposeLists, Selection; audit: compared with Go
CM-129 | ✅ same | KeyAndVmParityTests.Selection_RevokedAndPurposeLists, Selection; audit: compared with Go
CM-130 | ✅ same | KeyAndVmParityTests.Selection, SelectLatest_MatchesGo; audit: compared with Go
CM-131 | ✅ same | KeyAndVmParityTests.Selection_RevokedAndPurposeLists, Selection; audit: compared with Go
CM-132 | ✅ same | KeyAndVmParityTests.Signing_PinnedOtherDid_AndFutureRevocation; audit: compared with Go
CM-133 | ✅ same | KeyAndVmParityTests.Signing_PinnedOtherDid_AndFutureRevocation; audit: compared with Go
CM-134 | ✅ same | KeyAndVmParityTests.Signing_PinnedOtherDid_AndFutureRevocation; audit: compared with Go
CM-135 | ✅ same | KeyAndVmParityTests.Selection; audit: compared with Go
CM-136 | ✅ same | KeyAndVmParityTests.Selection; audit: compared with Go
CM-137 | ✅ same | KeyAndVmParityTests.Selection; audit: compared with Go
CM-138 | ✅ same | KeyAndVmParityTests.Selection; verify34: compared with Go
CM-139 | ✅ same | KeyAndVmParityTests.Selection_RevokedAndPurposeLists; audit: compared with Go
CM-140 | ✅ same | KeyAndVmParityTests.KeyKinds; audit: compared with Go
CM-141 | ✅ same | KeyAndVmParityTests.KeyKinds; audit: compared with Go
CM-142 | ✅ same | KeyAndVmParityTests.KeyMaterial; audit: compared with Go
CM-143 | ✅ same | KeyAndVmParityTests.KeyMaterial; audit: compared with Go
CM-144 | ✅ same | KeyAndVmParityTests.KeyMaterial; audit: compared with Go
CM-145 | ✅ same | KeyAndVmParityTests.KeyMaterial; audit: compared with Go
CM-146 | ✅ same | KeyAndVmParityTests.KeyMaterial; audit: compared with Go
CM-147 | ✅ same | KeyAndVmParityTests.KeyMaterial; verify34: compared with Go
CM-148 | ✅ same | KeyAndVmParityTests.KeyMaterial; verify34: compared with Go
CM-149 | ✅ same | KeyAndVmParityTests.KeyMaterial; audit: compared with Go
CM-150 | ✅ same | KeyAndVmParityTests.KeyMaterial; audit: compared with Go
CM-151 | ✅ same | KeyAndVmParityTests.KeyMaterial; audit: compared with Go
CM-152 | ✅ same | KeyAndVmParityTests.Multikeys_MatchGo; audit: compared with Go
CM-153 | ✅ same | KeyAndVmParityTests.Multikeys_MatchGo; audit: compared with Go
CM-154 | ✅ same | KeyAndVmParityTests.Multikeys_MatchGo; audit: compared with Go
CM-155 | ✅ same | KeyAndVmParityTests.Multikeys_MatchGo; audit: compared with Go
CM-156 | ✅ same | StatusGzipProofParityTests.StatusList_BitsAndBounds; audit: compared with Go
CM-157 | ✅ same | StatusGzipProofParityTests.StatusList_BitsAndBounds; audit: compared with Go
CM-158 | ✅ same | StatusGzipProofParityTests.StatusList_BitsAndBounds; audit: compared with Go
CM-159 | ✅ same | StatusGzipProofParityTests.StatusList_BitsAndBounds; audit: compared with Go
CM-160 | ✅ same | Verify34Tests.StatusClient_ReadsAMissingDataAsGo_UnlessRequired. Duplicate "data" members: .NET takes the last, Go merges them; verify34: compared with Go
CM-161 | ✅ same | Verify34Tests.StatusClient_ReadsAMissingDataAsGo_UnlessRequired (a response without "data" is read as Go reads it; StatusListClient.RequireData refuses it); verify34: compared with Go
CM-162 | ✅ same | StatusGzipProofParityTests.StatusList_Fetch (.NET also refuses a response without "data"; Go reports not revoked); verify34: compared with Go; member names fold as encoding/json (U+017F as s, U+212A as k): ReviewRound3Tests.StatusList_MemberWithLongS_IsReadAsRevocation_LikeGo
CM-163 | ✅ same | ProofMapGoVectorTests (JsonMap now parses and writes proofs through Proof.FromMap/ToMap); audit: compared with Go
CM-164 | ✅ same | ProofMapGoVectorTests (JsonMap now parses and writes proofs through Proof.FromMap/ToMap); audit: compared with Go
CM-165 | ✅ same | StatusGzipProofParityTests.Proof_SetsNullsAndPrecedence, Proof_RoundTripsWhatItRead; audit: compared with Go; Proof.FromMap folds names like Go: ReviewRound3Tests.Proof_MemberWithLongS_FillsTheTypedMember_LikeGo
CM-166 | ✅ same | StatusGzipProofParityTests.Proof_SetsNullsAndPrecedence, Proof_RoundTripsWhatItRead; verify34: compared with Go
CM-167 | ✅ same | StatusGzipProofParityTests.Proof_SetsNullsAndPrecedence, Proof_RoundTripsWhatItRead; audit: compared with Go
CM-168 | ✅ same | ProofMapGoVectorTests (JsonMap now parses and writes proofs through Proof.FromMap/ToMap); audit: compared with Go
CM-169 | ✅ same | StatusGzipProofParityTests.Proof_SetsNullsAndPrecedence, Proof_RoundTripsWhatItRead; audit: compared with Go
CM-170 | ✅ same | StatusGzipProofParityTests.Proof_SetsNullsAndPrecedence, Proof_RoundTripsWhatItRead; audit: compared with Go
CM-171 | ✅ same | StatusGzipProofParityTests.Proof_SetsNullsAndPrecedence; verify34: compared with Go
CM-172 | ✅ same | StatusGzipProofParityTests.Gzip_*; verify34: compared with Go; GoFlateTests (bytes equal Go's)
CM-173 | ✅ same | StatusGzipProofParityTests.Gzip_*; audit: compared with Go; GoFlateTests.GzipReader_DecidesAsGo, TrailingZeroBytesAfterTheLastMember_AreRefused
CM-174 | ✅ same | StatusGzipProofParityTests.Gzip_*; verify34: compared with Go
CM-175 | ✅ same | StatusGzipProofParityTests.Gzip_*; audit: compared with Go
CM-176 | ✅ same | StatusGzipProofParityTests.Gzip_*; audit: compared with Go
CM-177 | ✅ same | Verify34Tests.TimeWrapper_WritesBackWhatItRead; verify34: compared with Go
CM-178 | ✅ same | Verify34Tests.TimeWrapper_NullInvalidAndConstructed; verify34: compared with Go
CM-179 | ✅ same | Util.MergeCustomFields / AddCustomFields; GoJsonMapTests.CustomFieldHelpers_BehaveAsGo; verify34: compared with Go
CM-180 | ✅ same | SdJwtParityTests.Build_AcceptsJsonElementValues_AndDoesNotMutateInput; verify34: compared with Go

Compared with Go: 209 of 209 IDs (146 in the audit, 63 in verify34).
