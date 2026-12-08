# 3. Common support: .NET parity

Deliberate differences outside the listed cases: base64url stays strict (Go's JWT, SD-JWT and JWK decoders also
accept non-zero trailing bits and CR/LF); signing refuses a keyCompromise method that has no "revoked" time;
the HTTP resolver and status client keep the SSRF guard and size caps. Go's empty-array-becomes-null in
SD-JWT reconstruction is mirrored.

CM-A01 | ✅ same | SdJwtParityTests.Build_DisclosureShapes, Decoys; Common/SdJwt (Go verified .NET output)
CM-A02 | ✅ same | SdJwtParityTests.IsSdJwt, Parse_Variants
CM-A03 | ✅ same | SdJwtParityTests.Parse_Variants
CM-A04 | ✅ same | SdJwtParityTests.Reconstruct_GoIssuedPayload_MatchesGo
CM-A05 | ✅ same | constants and TargetKind in SdJwt.cs
CM-A06 | ✅ same | Jwt.JwtSigner.SignString; SignerProviderTests.JwtSignString_TrimsTheRecoveryByte
CM-A07 | ✅ same | Jwt.SigningKey.Resolve/Accept; JwtParityTests.SigningKey_Resolve_ThenSameTokenBytesAsGo
CM-A08 | ✅ same | Jwt.JwtVerifier.Verify; JwtParityTests.Verify_GoTokens
CM-A09 | ✅ same | AlgES256K/AlgES256/AlgForKeyKind/VerifyEcdsa; Go ES256K.Sign is covered by Signers.DefaultProvider
CM-A10 | ✅ same | Signers.ISignerProvider, IAlgorithmProvider, SignerProvider.AlgorithmOf
CM-A11 | ✅ same | Signers.DefaultProvider; SignerProviderTests.Default_SignsTheSameBytesAsGo
CM-A12 | ✅ same | Signers.P256Provider (ECDsa ctor, FromHex, FromFunc, PublicKey, NormalizeLowS)
CM-A13 | ✅ same | Signers.RsaProvider; Go verified all six algs
CM-A14 | ✅ same | DidDocument, VerificationMethodEntry, Jwk (n/e added), DidDocument.Parse
CM-A15 | ✅ same | IDidDocumentResolver (synchronous, no cancellation token), VerificationMethodResolver(httpClient)
CM-A16 | ✅ same | StaticDidResolver, VerificationMethodBuilder; KeyAndVmParityTests.Builders_MatchGo
CM-A17 | ✅ same | VerificationMethodKeyKindExtensions.FromEntry (VMIsX = compare the kind)
CM-A18 | ✅ same | ResolveSigningVm.Select*, EnsureVmAuthorizedForPurpose
CM-A19 | ✅ same | ResolveSigningVm.Resolve/ResolveVerificationMethodUrlForKey/Normalize/DidFrom/Find
CM-A20 | ✅ same | RevocationReasons
CM-A21 | ✅ same | VerificationMethodMaterial
CM-A22 | ✅ same | Multikey (+ Util.Multibase); KeyAndVmParityTests.Multikeys_MatchGo
CM-A23 | ✅ same | StatusListClient
CM-A24 | ✅ same | StatusListCredential* models; StatusGzipProofParityTests.StatusList_Fetch
CM-A25 | ✅ same | Dto.Proof.FromMap/ToMap/Domains; StatusGzipProofParityTests.Proof_*
CM-A26 | ✅ same | Compression.Gzip; Go read .NET output and the reverse
CM-A27 | N/A | TimeWrapper not ported: no Go code outside util uses it (nothing on the wire)
CM-A28 | ✅ same | Util.SerializeTypes/SerializeContexts/MapSlice, Dto.Proof.SerializeProofs
CM-A29 | ⚠️ unverified | ToMap/SplitJsonObj/ShallowCopyObj/CopyExcept/Select ported; *CustomFields helpers not (no Go caller)
CM-001 | ✅ same | SdJwtParityTests.Build_DisclosureShapes, Build_PathSpacingParentChildOrderAndAlgorithms
CM-002 | ✅ same | SdJwtParityTests.Build_DisclosureShapes, Build_PathSpacingParentChildOrderAndAlgorithms
CM-003 | ✅ same | SdJwtParityTests.Build_DisclosureShapes, Build_PathSpacingParentChildOrderAndAlgorithms
CM-004 | ✅ same | SdJwtParityTests.Build_DisclosureShapes, Build_PathSpacingParentChildOrderAndAlgorithms
CM-005 | ✅ same | SdJwtParityTests.Build_DisclosureShapes, Build_PathSpacingParentChildOrderAndAlgorithms
CM-006 | ✅ same | SdJwtParityTests.Build_PathSpacingParentChildOrderAndAlgorithms, Build_RejectsBadPaths
CM-007 | ✅ same | SdJwtParityTests.Build_PathSpacingParentChildOrderAndAlgorithms, Build_RejectsBadPaths
CM-008 | ✅ same | SdJwtParityTests.Build_PathSpacingParentChildOrderAndAlgorithms, Build_RejectsBadPaths
CM-009 | ✅ same | SdJwtParityTests.Build_RejectsBadPaths
CM-010 | ✅ same | SdJwtParityTests.Build_RejectsBadPaths
CM-011 | ✅ same | SdJwtParityTests.Build_RejectsBadPaths
CM-012 | ✅ same | SdJwtParityTests.Build_PathSpacingParentChildOrderAndAlgorithms
CM-013 | ✅ same | SdJwtParityTests.Build_DisclosureShapes
CM-014 | ✅ same | SdJwtParityTests.Build_AcceptsJsonElementValues_AndDoesNotMutateInput
CM-015 | ✅ same | SdJwtParityTests.Build_PathSpacingParentChildOrderAndAlgorithms
CM-016 | ✅ same | SdJwtParityTests.Build_PathSpacingParentChildOrderAndAlgorithms
CM-017 | ✅ same | SdJwtParityTests.Build_ShuffleAndArrayDecoys, Reconstruct_GoIssuedPayload_MatchesGo
CM-018 | ✅ same | SdJwtParityTests.Build_DisclosureShapes
CM-019 | ✅ same | SdJwtParityTests.Build_ShuffleAndArrayDecoys
CM-020 | ✅ same | SdJwtParityTests.Decoys, Build_ShuffleAndArrayDecoys
CM-021 | ✅ same | SdJwtParityTests.Decoys, Build_ShuffleAndArrayDecoys
CM-022 | ✅ same | SdJwtParityTests.Decoys, Build_ShuffleAndArrayDecoys
CM-023 | ✅ same | SdJwtParityTests.Decoys, Build_ShuffleAndArrayDecoys
CM-024 | ✅ same | SdJwtParityTests.Decoys, Build_ShuffleAndArrayDecoys
CM-025 | ✅ same | SdJwtParityTests.Decoys, Build_ShuffleAndArrayDecoys
CM-026 | ✅ same | SdJwtParityTests.Decoys, Build_ShuffleAndArrayDecoys
CM-027 | ✅ same | SdJwtParityTests.Decoys, Build_ShuffleAndArrayDecoys
CM-028 | ✅ same | SdJwtParityTests.IsSdJwt
CM-029 | ✅ same | SdJwtParityTests.Parse_Variants
CM-030 | ✅ same | SdJwtParityTests.Parse_Variants
CM-031 | ✅ same | SdJwtParityTests.Parse_Variants
CM-032 | ✅ same | SdJwtParityTests.Parse_Variants
CM-033 | ✅ same | SdJwtParityTests.Parse_Variants
CM-034 | ✅ same | SdJwtParityTests.Parse_Variants
CM-035 | ✅ same | SdJwtParityTests.Build_DisclosureShapes
CM-036 | ✅ same | SdJwtParityTests.Disclosure_BadShapes, Reconstruct_Rejections
CM-037 | ✅ same | SdJwtParityTests.Reconstruct_GoIssuedPayload_MatchesGo
CM-038 | ✅ same | SdJwtParityTests.Reconstruct_Rejections (payloads without _sd_alg matched by sha-256 digests)
CM-039 | ✅ same | SdJwtParityTests.Reconstruct_Rejections
CM-040 | ✅ same | SdJwtParityTests.Reconstruct_Rejections
CM-041 | ✅ same | SdJwtParityTests.Reconstruct_WithheldDisclosures
CM-042 | ✅ same | SdJwtParityTests.Reconstruct_WithheldDisclosures
CM-043 | ✅ same | SdJwtParityTests.Reconstruct_Rejections
CM-044 | ✅ same | SdJwtParityTests.Reconstruct_Rejections
CM-045 | ✅ same | SdJwtParityTests.Reconstruct_Rejections
CM-046 | ✅ same | SdJwtParityTests.Reconstruct_Rejections
CM-047 | ✅ same | SdJwtParityTests.Reconstruct_Rejections
CM-048 | ✅ same | SdJwtParityTests.Reconstruct_Rejections
CM-049 | ✅ same | SdJwtParityTests.Reconstruct_Rejections
CM-050 | ✅ same | SdJwtParityTests.Reconstruct_Rejections
CM-051 | ✅ same | SdJwtParityTests.Reconstruct_Rejections
CM-052 | ✅ same | SdJwtParityTests.Reconstruct_Rejections
CM-053 | ✅ same | SdJwtParityTests.Reconstruct_Rejections
CM-054 | ✅ same | SignerProviderTests.JwtSignString_TrimsTheRecoveryByte
CM-055 | ✅ same | SignerProviderTests.JwtSignString_TrimsTheRecoveryByte
CM-056 | ✅ same | SignerProviderTests.JwtSignString_TrimsTheRecoveryByte
CM-057 | ✅ same | SignerProviderTests.SigningKey_Accept
CM-058 | ✅ same | SignerProviderTests.SigningKey_Accept
CM-059 | ✅ same | SignerProviderTests.SigningKey_Accept
CM-060 | ✅ same | SignerProviderTests.SigningKey_Accept
CM-061 | ✅ same | SignerProviderTests.SigningKey_Accept
CM-062 | ✅ same | JwtParityTests.SigningKey_Resolve_ThenSameTokenBytesAsGo
CM-063 | ✅ same | no separate ES256K object (key is typed string); bad hex refused: SignerProviderTests.Default_RefusesBadKeys
CM-064 | ✅ same | JwtParityTests.Verify_HeaderRules
CM-065 | ✅ same | JwtParityTests.Verify_HeaderRules
CM-066 | ✅ same | JwtParityTests.Verify_HeaderRules
CM-067 | ✅ same | JwtParityTests.Verify_HeaderRules
CM-068 | ✅ same | JwtParityTests.Verify_HeaderRules
CM-069 | ✅ same | JwtParityTests.Verify_HeaderRules
CM-070 | ✅ same | JwtParityTests.Verify_HighSAccepted_OtherLengthsRejected
CM-071 | ✅ same | JwtParityTests.Verify_HighSAccepted_OtherLengthsRejected
CM-072 | ✅ same | JwtParityTests.Verify_HeaderRules
CM-073 | ✅ same | JwtParityTests.Verify_ProofPurpose
CM-074 | ✅ same | JwtParityTests.Verify_ProofPurpose
CM-075 | ✅ same | JwtParityTests.Verify_ProofPurpose
CM-076 | ✅ same | JwtParityTests.Verify_ProofPurpose
CM-077 | ✅ same | JwtParityTests.Verify_ProofPurpose
CM-078 | ✅ same | JwtParityTests.Verify_ProofPurpose
CM-079 | ✅ same | JwtParityTests.Verify_ProofPurpose
CM-080 | ✅ same | JwtParityTests.Verify_ProofPurpose
CM-081 | ✅ same | JwtParityTests.Verify_Signer
CM-082 | ✅ same | JwtParityTests.Verify_Signer
CM-083 | ✅ same | JwtParityTests.Verify_Signer
CM-084 | ✅ same | JwtParityTests.Verify_Signer
CM-085 | ✅ same | JwtParityTests.Verify_Signer
CM-086 | ✅ same | JwtParityTests.Verify_Signer, Verify_CaseVariantSignerKey_Rejected
CM-087 | ✅ same | JwtParityTests.Verify_Signer, Verify_CaseVariantSignerKey_Rejected
CM-088 | ✅ same | JwtParityTests.Verify_RevocationAndPurpose, JwtVerifierTests.FractionalAndNullIat_AreAccepted
CM-089 | ✅ same | JwtParityTests.Verify_RevocationAndPurpose
CM-090 | ✅ same | JwtParityTests.CheckTimeClaims
CM-091 | ✅ same | JwtParityTests.Verify_RevocationAndPurpose
CM-092 | ✅ same | JwtParityTests.Verify_RevocationAndPurpose
CM-093 | ✅ same | JwtParityTests.Verify_RevocationAndPurpose
CM-094 | ✅ same | JwtParityTests.Verify_RevocationAndPurpose
CM-095 | ✅ same | JwtParityTests.Verify_RevocationAndPurpose
CM-096 | ✅ same | JwtParityTests.CheckTimeClaims (Jwt.JwtClaims; VC/VP must call it)
CM-097 | ✅ same | SignerProviderTests.Default_*
CM-098 | ✅ same | SignerProviderTests.Default_*
CM-099 | ✅ same | SignerProviderTests.Default_*
CM-100 | ✅ same | SignerProviderTests.P256_FromHexAndFromKeyObject_AreLowSAndVerify
CM-101 | ✅ same | SignerProviderTests.NormalizeLowS_MatchesGoTable
CM-102 | ✅ same | govec: Go jose jws.Verify accepted tokens from both P256Provider forms
CM-103 | ✅ same | SignerProviderTests.P256_ShortScalarIsPadded_BadKeysRefused
CM-104 | ✅ same | SignerProviderTests.P256_ShortScalarIsPadded_BadKeysRefused
CM-105 | ✅ same | SignerProviderTests.P256_ShortScalarIsPadded_BadKeysRefused
CM-106 | ✅ same | SignerProviderTests.P256_Callback_PassesOutputThrough
CM-107 | ✅ same | SignerProviderTests.Rsa_DefaultAndErrors
CM-108 | ✅ same | SignerProviderTests.Rsa_SignsThePreHashedDigest; Go verified all six
CM-109 | ✅ same | SignerProviderTests.Rsa_DefaultAndErrors
CM-110 | ✅ same | SignerProviderTests.Rsa_DefaultAndErrors
CM-111 | ✅ same | SignerProviderTests.Default_RefusesAShortDigest_AndDeclaresNoAlgorithm, P256_*
CM-112 | ✅ same | KeyAndVmParityTests.HttpResolver_PathAndBody (.NET also blocks private hosts by default, caps 1 MiB, no redirects)
CM-113 | ✅ same | KeyAndVmParityTests.HttpResolver_Rejects, HttpResolver_PathAndBody
CM-114 | ✅ same | KeyAndVmParityTests.HttpResolver_ClientOverride_AndNullMembers
CM-115 | ✅ same | KeyAndVmParityTests.StaticResolver
CM-116 | ✅ same | KeyAndVmParityTests.StaticResolver
CM-117 | ✅ same | KeyAndVmParityTests.StaticResolver
CM-118 | ✅ same | KeyAndVmParityTests.StaticResolver
CM-119 | ✅ same | KeyAndVmParityTests.Builders_MatchGo
CM-120 | ✅ same | KeyAndVmParityTests.Builders_MatchGo
CM-121 | ✅ same | KeyAndVmParityTests.Builders_MatchGo
CM-122 | ✅ same | KeyAndVmParityTests.Builders_MatchGo
CM-123 | ✅ same | ResolveSigningVmTests.NormalizeVerificationMethodUrl
CM-124 | ✅ same | KeyAndVmParityTests.Selection
CM-125 | ✅ same | KeyAndVmParityTests.Selection
CM-126 | ✅ same | KeyAndVmParityTests.Selection_RevokedAndPurposeLists
CM-127 | ✅ same | KeyAndVmParityTests.SelectLatest_MatchesGo, Selection
CM-128 | ✅ same | KeyAndVmParityTests.Selection_RevokedAndPurposeLists, Selection
CM-129 | ✅ same | KeyAndVmParityTests.Selection_RevokedAndPurposeLists, Selection
CM-130 | ✅ same | KeyAndVmParityTests.Selection, SelectLatest_MatchesGo
CM-131 | ✅ same | KeyAndVmParityTests.Selection_RevokedAndPurposeLists, Selection
CM-132 | ✅ same | KeyAndVmParityTests.Signing_PinnedOtherDid_AndFutureRevocation
CM-133 | ✅ same | KeyAndVmParityTests.Signing_PinnedOtherDid_AndFutureRevocation
CM-134 | ✅ same | KeyAndVmParityTests.Signing_PinnedOtherDid_AndFutureRevocation
CM-135 | ✅ same | KeyAndVmParityTests.Selection
CM-136 | ✅ same | KeyAndVmParityTests.Selection
CM-137 | ✅ same | KeyAndVmParityTests.Selection
CM-138 | ✅ same | KeyAndVmParityTests.Selection
CM-139 | ✅ same | KeyAndVmParityTests.Selection_RevokedAndPurposeLists
CM-140 | ✅ same | KeyAndVmParityTests.KeyKinds
CM-141 | ✅ same | KeyAndVmParityTests.KeyKinds
CM-142 | ✅ same | KeyAndVmParityTests.KeyMaterial
CM-143 | ✅ same | KeyAndVmParityTests.KeyMaterial
CM-144 | ✅ same | KeyAndVmParityTests.KeyMaterial
CM-145 | ✅ same | KeyAndVmParityTests.KeyMaterial
CM-146 | ✅ same | KeyAndVmParityTests.KeyMaterial
CM-147 | ✅ same | KeyAndVmParityTests.KeyMaterial
CM-148 | ✅ same | KeyAndVmParityTests.KeyMaterial
CM-149 | ✅ same | KeyAndVmParityTests.KeyMaterial
CM-150 | ✅ same | KeyAndVmParityTests.KeyMaterial
CM-151 | ✅ same | KeyAndVmParityTests.KeyMaterial
CM-152 | ✅ same | KeyAndVmParityTests.Multikeys_MatchGo
CM-153 | ✅ same | KeyAndVmParityTests.Multikeys_MatchGo
CM-154 | ✅ same | KeyAndVmParityTests.Multikeys_MatchGo
CM-155 | ✅ same | KeyAndVmParityTests.Multikeys_MatchGo
CM-156 | ✅ same | StatusGzipProofParityTests.StatusList_BitsAndBounds
CM-157 | ✅ same | StatusGzipProofParityTests.StatusList_BitsAndBounds
CM-158 | ✅ same | StatusGzipProofParityTests.StatusList_BitsAndBounds
CM-159 | ✅ same | StatusGzipProofParityTests.StatusList_BitsAndBounds
CM-160 | ✅ same | StatusGzipProofParityTests.StatusList_Fetch (.NET also refuses a response without "data"; Go reports not revoked)
CM-161 | ✅ same | StatusGzipProofParityTests.StatusList_Fetch (.NET also refuses a response without "data"; Go reports not revoked)
CM-162 | ✅ same | StatusGzipProofParityTests.StatusList_Fetch (.NET also refuses a response without "data"; Go reports not revoked)
CM-163 | ✅ same | ProofMapGoVectorTests (JsonMap now parses and writes proofs through Proof.FromMap/ToMap)
CM-164 | ✅ same | ProofMapGoVectorTests (JsonMap now parses and writes proofs through Proof.FromMap/ToMap)
CM-165 | ✅ same | StatusGzipProofParityTests.Proof_SetsNullsAndPrecedence, Proof_RoundTripsWhatItRead
CM-166 | ✅ same | StatusGzipProofParityTests.Proof_SetsNullsAndPrecedence, Proof_RoundTripsWhatItRead
CM-167 | ✅ same | StatusGzipProofParityTests.Proof_SetsNullsAndPrecedence, Proof_RoundTripsWhatItRead
CM-168 | ✅ same | ProofMapGoVectorTests (JsonMap now parses and writes proofs through Proof.FromMap/ToMap)
CM-169 | ✅ same | StatusGzipProofParityTests.Proof_SetsNullsAndPrecedence, Proof_RoundTripsWhatItRead
CM-170 | ✅ same | StatusGzipProofParityTests.Proof_SetsNullsAndPrecedence, Proof_RoundTripsWhatItRead
CM-171 | ✅ same | StatusGzipProofParityTests.Proof_SetsNullsAndPrecedence
CM-172 | ✅ same | StatusGzipProofParityTests.Gzip_*
CM-173 | ✅ same | StatusGzipProofParityTests.Gzip_*
CM-174 | ✅ same | StatusGzipProofParityTests.Gzip_*
CM-175 | ✅ same | StatusGzipProofParityTests.Gzip_*
CM-176 | ✅ same | StatusGzipProofParityTests.Gzip_*
CM-177 | N/A | TimeWrapper not ported: unused by the Go SDK itself, nothing on the wire
CM-178 | N/A | TimeWrapper not ported: unused by the Go SDK itself, nothing on the wire
CM-179 | N/A | custom-field merge helpers not ported: no Go caller
CM-180 | ✅ same | SdJwtParityTests.Build_AcceptsJsonElementValues_AndDoesNotMutateInput
