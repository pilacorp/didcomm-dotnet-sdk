# Module 4: Proofs and canonicalization

ID | status | test or reason
---|---|---
DI-A01 | ✅ same | GoJsonMapTests.ToJson_WritesGosBytes: bytes pinned from Go v1.14.1
DI-A02 | ✅ same | JsonMapBehaviourTests.Signing_*; .NET-signed documents verified by Go; audit: compared with Go
DI-A03 | ✅ same | JsonMapBehaviourTests.Signing_*; .NET-signed documents verified by Go; audit: compared with Go
DI-A04 | ✅ same | JsonMapBehaviourTests.Secp256k1_*; Go accepts the .NET proof; audit: compared with Go
DI-A05 | ✅ same | JsonMap.AddJwsProof; Go accepts RS*/PS*/ES256
DI-A06 | ✅ same | JsonMap.AddEcdsaSdBaseProof / DeriveEcdsaSd; Go verifies both, and derives from a .NET base; audit: compared with Go
DI-A07 | ✅ same | JsonMap.AddEcdsaSdBaseProof / DeriveEcdsaSd; Go verifies both, and derives from a .NET base; audit: compared with Go
DI-A08 | ✅ same | JsonMapBehaviourTests.ExternalSigning
DI-A09 | ✅ same | JsonMapBehaviourTests.ExternalSigning
DI-A10 | ✅ same | JsonMapBehaviourTests.Dispatch, ProofObject_RoundTripsEveryMember; audit: compared with Go
DI-A11 | ✅ same | JsonMapBehaviourTests.Dispatch, ProofObject_RoundTripsEveryMember; audit: compared with Go
DI-A12 | ✅ same | GoProofInteropTests.W3cEcdsaRdfcVector
DI-A13 | ✅ same | GoProofInteropTests.Digests_MatchGo; audit: compared with Go
DI-A14 | ✅ same | JsonMapBehaviourTests.Dispatch
DI-A15 | ✅ same | JsonMapBehaviourTests.SuiteFollowsTheKey
DI-A16 | ✅ same | JsonMapBehaviourTests.DidFromFieldAndSignerDid
DI-A18 | ✅ same | constants on JsonMap
DI-A19 | ✅ same | JsonMap/JsonProof; JsonMapBehaviourTests.ProofObject_RoundTripsEveryMember; audit: compared with Go
DI-A20 | ✅ same | EcdsaSdTests (W3C vectors), GoProofInteropTests; audit: compared with Go
DI-A21 | ✅ same | EcdsaSdTests (W3C vectors), GoProofInteropTests; audit: compared with Go
DI-A22 | ✅ same | EcdsaSdTests (W3C vectors), GoProofInteropTests; audit: compared with Go
DI-A23 | ✅ same | EcdsaSdTests (W3C vectors), GoProofInteropTests
DI-A24 | ✅ same | Crypto/Secp256k1; GoProofInteropTests.VerifyJsonSignature_MatchesGo; audit: compared with Go
DI-A25 | ✅ same | Crypto/Secp256k1; GoProofInteropTests.VerifyJsonSignature_MatchesGo; audit: compared with Go
DI-A26 | ✅ same | EcdsaRawVerifier / EcdsaKeyVerifier; JsonMapBehaviourTests.RawVerifiers (VerifyKeyPairFromHex also tolerates 0x); audit: compared with Go
DI-A27 | ✅ same | EcdsaKeyVerifier takes bare hex as Go; GoAuditCommonTests; audit: compared with Go
DI-A28 | ✅ same | EcdsaRawVerifier / EcdsaKeyVerifier; JsonMapBehaviourTests.RawVerifiers (VerifyKeyPairFromHex also tolerates 0x)
DI-A29 | ✅ same | Crypto/RsaJwsVerifier; GoProofInteropTests jwsRS*/jwsPS* (Go max-salt PSS); audit: compared with Go
DI-A30 | ✅ same | through JsonMap.VerifyProof only, with the added document binding; audit: compared with Go
DI-A31 | ✅ same | GoCanonTests, EcdsaSdTests; audit: compared with Go
DI-A32 | ✅ same | GoCanonTests, EcdsaSdTests; audit: compared with Go
DI-A33 | ✅ same | Canonicalizer.CanonicalizeDocument; GoProofInteropTests.LegacyCanonicalization_MatchesGo; audit: compared with Go
DI-A34 | ✅ same | SdJsonLd; JsonMapBehaviourTests.Canonicalizers_HandleHostileShapes; audit: compared with Go
DI-A35 | ✅ same | ProcessorBoundsTests
DI-A36 | ✅ same | ProcessorBoundsTests; audit: compared with Go
DI-A37 | N/A | no consumer in Go
DI-A38 | ✅ same | VcContentAndOptionTests.SchemaValidation_*; audit: compared with Go
DI-A39 | ✅ same | DidV2/Rfc8785 (Transform(byte[]), NumberToJson now public); audit: compared with Go
DI-001 | ✅ same | JsonMapBehaviourTests.Signing_WritesTheWireShape_AndAppendsToAProofSet; audit: compared with Go
DI-002 | ✅ same | GoProofInteropTests.W3cEcdsaRdfcVector; audit: compared with Go
DI-003 | ✅ same | GoProofInteropTests.GoSignedDocument_Verifies(rdfcExtra), ChangedProofOption_IsRejected; audit: compared with Go
DI-004 | ✅ same | GoProofInteropTests.GoSignedDocument_Verifies(rdfcExtra), ChangedProofOption_IsRejected; audit: compared with Go
DI-005 | ✅ same | JsonMapBehaviourTests.Signing_WritesTheWireShape_AndAppendsToAProofSet; audit: compared with Go
DI-006 | ✅ same | JsonMapBehaviourTests.Signing_WritesTheWireShape_AndAppendsToAProofSet; audit: compared with Go
DI-007 | ✅ same | JsonMapBehaviourTests.ProofConfiguration_NeedsAContext; audit: compared with Go
DI-008 | ✅ same | JsonMapBehaviourTests.Signing_CompletesTheContextOnce
DI-009 | ✅ same | JsonMapBehaviourTests.Signing_CompletesTheContextOnce
DI-010 | ✅ same | JsonMapBehaviourTests.Signing_CompletesTheContextOnce; audit: compared with Go
DI-011 | ✅ same | JsonMapBehaviourTests.Signing_CompletesTheContextOnce; audit: compared with Go
DI-012 | ✅ same | JsonMapBehaviourTests.Signing_CompletesTheContextOnce
DI-013 | ✅ same | JsonMapBehaviourTests.Signing_FailureLeavesTheDocumentUntouched
DI-014 | ✅ same | JsonMapBehaviourTests.Signing_FailureLeavesTheDocumentUntouched
DI-015 | ✅ same | JsonMapBehaviourTests.Signing_FailureLeavesTheDocumentUntouched
DI-016 | ✅ same | JsonMapBehaviourTests.Signing_FailureLeavesTheDocumentUntouched
DI-017 | ✅ same | P256SignerTests
DI-018 | ✅ same | JsonMapBehaviourTests.Signing_WritesTheWireShape_AndAppendsToAProofSet; audit: compared with Go
DI-019 | ✅ same | GoProofInteropTests.W3cEcdsaRdfcVector
DI-020 | ✅ same | GoProofInteropTests.W3cEcdsaRdfcVector; audit: compared with Go
DI-021 | ✅ same | GoProofInteropTests.ChangedProofOption_IsRejected, TamperedBody_IsRejected; audit: compared with Go
DI-022 | ✅ same | GoProofInteropTests.ChangedProofOption_IsRejected, TamperedBody_IsRejected; audit: compared with Go
DI-023 | ✅ same | GoProofInteropTests.ChangedProofOption_IsRejected, TamperedBody_IsRejected; audit: compared with Go
DI-024 | ✅ same | GoProofInteropTests.ChangedProofOption_IsRejected, TamperedBody_IsRejected; audit: compared with Go
DI-025 | ✅ same | GoProofInteropTests.ChangedProofOption_IsRejected, TamperedBody_IsRejected; audit: compared with Go
DI-026 | ✅ same | JsonMapBehaviourTests.EcdsaRdfc_ProofValueForms; audit: compared with Go
DI-027 | ✅ same | JsonMapBehaviourTests.EcdsaRdfc_ProofValueForms (secp256k1; a P-384 VM already fails in VerificationMethodMaterial); audit: compared with Go
DI-028 | ✅ same | JsonMapBehaviourTests.EcdsaRdfc_ProofValueForms; audit: compared with Go
DI-029 | ✅ same | GoProofInteropTests legacyP256/legacySecp (a P-384 legacy key is not parsed by VerificationMethodMaterial, owned by common); audit: compared with Go
DI-030 | ✅ same | JsonMapBehaviourTests.RevokedKey_IsRejectedByEverySuite; audit: compared with Go
DI-031 | ✅ same | JsonMapBehaviourTests.Dispatch; audit: compared with Go
DI-032 | ✅ same | JsonMapBehaviourTests.Dispatch; audit: compared with Go
DI-033 | ✅ same | JsonMapBehaviourTests.Dispatch; audit: compared with Go
DI-034 | ✅ same | JsonMapBehaviourTests.Dispatch
DI-035 | ✅ same | GoProofInteropTests.GoSignedDocument_Verifies(proofSet), JsonMapBehaviourTests.Dispatch; audit: compared with Go
DI-036 | ✅ same | GoProofInteropTests.GoSignedDocument_Verifies(proofSet), JsonMapBehaviourTests.Dispatch; audit: compared with Go
DI-037 | ✅ same | JsonMapBehaviourTests.Dispatch; audit: compared with Go
DI-038 | ✅ same | JsonMapBehaviourTests.Dispatch; audit: compared with Go
DI-039 | ✅ same | JsonMapBehaviourTests.Dispatch; audit: compared with Go
DI-040 | ✅ same | JsonMapBehaviourTests.Dispatch; audit: compared with Go
DI-041 | ✅ same | JsonMapBehaviourTests.DidFromFieldAndSignerDid; audit: compared with Go
DI-042 | ✅ same | JsonMapBehaviourTests.DidFromFieldAndSignerDid
DI-043 | ✅ same | JsonMapBehaviourTests.Dispatch
DI-044 | ✅ same | JsonMapBehaviourTests.ExternalSigning
DI-045 | ✅ same | JsonMapBehaviourTests.ExternalSigning
DI-046 | ✅ same | JsonMapBehaviourTests.ExternalSigning
DI-047 | ✅ same | JsonMapBehaviourTests.ExternalSigning
DI-048 | ✅ same | JsonMapBehaviourTests.ExternalSigning
DI-049 | ✅ same | JsonMapBehaviourTests.ProofConfiguration_NeedsAContext
DI-050 | ✅ same | JsonMapBehaviourTests.ExternalSigning
DI-051 | ✅ same | JsonMapBehaviourTests.ExternalSigning
DI-052 | ✅ same | JsonMapBehaviourTests.ProofObject_RoundTripsEveryMember (unlike Go, keys are matched case-sensitively); audit: compared with Go
DI-053 | ✅ same | JsonMapBehaviourTests.ProofObject_RoundTripsEveryMember (unlike Go, keys are matched case-sensitively); audit: compared with Go
DI-054 | ✅ same | JsonMapBehaviourTests.ProofObject_RoundTripsEveryMember (unlike Go, keys are matched case-sensitively); audit: compared with Go
DI-055 | ✅ same | JsonMapBehaviourTests.ProofObject_RoundTripsEveryMember (unlike Go, keys are matched case-sensitively); audit: compared with Go
DI-056 | ✅ same | JsonMapBehaviourTests.ProofObject_RoundTripsEveryMember (unlike Go, keys are matched case-sensitively)
DI-057 | ✅ same | JsonMapBehaviourTests.PurposeAndRevocation; audit: compared with Go
DI-058 | ✅ same | JsonMapBehaviourTests.PurposeAndRevocation; audit: compared with Go
DI-059 | ✅ same | JsonMapBehaviourTests.PurposeAndRevocation; audit: compared with Go
DI-060 | ✅ same | JsonMapBehaviourTests.PurposeAndRevocation; audit: compared with Go
DI-061 | ✅ same | JsonMapBehaviourTests.PurposeAndRevocation; audit: compared with Go
DI-062 | ✅ same | JsonMapBehaviourTests.PurposeAndRevocation; audit: compared with Go
DI-063 | ✅ same | JsonMapBehaviourTests.PurposeAndRevocation; audit: compared with Go
DI-064 | ✅ same | JsonMapBehaviourTests.PurposeAndRevocation; audit: compared with Go
DI-065 | ✅ same | JsonMapBehaviourTests.PurposeAndRevocation; audit: compared with Go
DI-066 | ✅ same | JsonMapBehaviourTests.PurposeAndRevocation; audit: compared with Go
DI-067 | ✅ same | JsonMapBehaviourTests.SuiteFollowsTheKey
DI-068 | ✅ same | JsonMapBehaviourTests.Secp256k1_WireFormatAndLowS; audit: compared with Go
DI-069 | ✅ same | GoProofInteropTests secp (Go-signed) and ChangedProofOption_IsRejected; audit: compared with Go
DI-070 | ✅ same | JsonMapBehaviourTests.Secp256k1_WireFormatAndLowS
DI-071 | ✅ same | JsonMapBehaviourTests.Secp256k1_WireFormatAndLowS
DI-072 | ✅ same | JsonMapBehaviourTests.Secp256k1_VerificationIsStrict; audit: compared with Go
DI-073 | ✅ same | JsonMapBehaviourTests.Secp256k1_VerificationIsStrict; audit: compared with Go
DI-074 | ✅ same | JsonMapBehaviourTests.Secp256k1_VerificationIsStrict; audit: compared with Go
DI-075 | ✅ same | JsonMapBehaviourTests.Secp256k1_VerificationIsStrict
DI-076 | ✅ same | JsonMapBehaviourTests.Secp256k1_VerificationIsStrict; audit: compared with Go
DI-077 | ✅ same | JsonMapBehaviourTests.Secp256k1_VerificationIsStrict; audit: compared with Go
DI-078 | ✅ same | GoProofInteropTests secp (Go-signed) and ChangedProofOption_IsRejected; audit: compared with Go
DI-079 | ✅ same | GoProofInteropTests secp (Go-signed) and ChangedProofOption_IsRejected; audit: compared with Go
DI-080 | ✅ same | JsonMapBehaviourTests.Secp256k1_VerificationIsStrict; audit: compared with Go
DI-081 | ✅ same | JsonMapBehaviourTests.Secp256k1_SigningRefusals, Signing_FailureLeavesTheDocumentUntouched
DI-082 | ✅ same | JsonMapBehaviourTests.Secp256k1_SigningRefusals, Signing_FailureLeavesTheDocumentUntouched
DI-083 | ✅ same | curve compared by order N
DI-084 | ✅ same | JsonMapBehaviourTests.Secp256k1_WireFormatAndLowS; audit: compared with Go
DI-085 | ✅ same | JsonMapBehaviourTests.Secp256k1_SigningRefusals, Signing_FailureLeavesTheDocumentUntouched
DI-086 | ✅ same | JsonMapBehaviourTests.Secp256k1_SigningRefusals, Signing_FailureLeavesTheDocumentUntouched
DI-087 | ✅ same | JsonMapBehaviourTests.Secp256k1_SigningRefusals, Signing_FailureLeavesTheDocumentUntouched
DI-088 | ✅ same | GoProofInteropTests.Secp256k1SuiteContext_MatchesGo
DI-089 | ✅ same | GoProofInteropTests.Secp256k1SuiteContext_MatchesGo
DI-090 | ✅ same | JsonMapBehaviourTests.Secp256k1_SigningRefusals, Signing_FailureLeavesTheDocumentUntouched
DI-091 | ✅ same | GoProofInteropTests jws* (both directions with Go); audit: compared with Go
DI-092 | ✅ same | GoProofInteropTests jws* (both directions with Go)
DI-093 | ✅ same | GoProofInteropTests jws* (both directions with Go); audit: compared with Go
DI-094 | ✅ same | GoProofInteropTests jws* (both directions with Go); audit: compared with Go
DI-095 | ✅ same | GoProofInteropTests jws* (both directions with Go); audit: compared with Go
DI-096 | ✅ same | GoProofInteropTests jws* (both directions with Go); audit: compared with Go
DI-097 | ✅ same | JsonMapBehaviourTests.JsonWebSignature2020_Refusals; audit: compared with Go
DI-098 | ✅ same | JsonMapBehaviourTests.JsonWebSignature2020_Refusals; audit: compared with Go
DI-099 | ✅ same | JsonMapBehaviourTests.JsonWebSignature2020_Refusals
DI-100 | ✅ same | VC/VP AddProofByKey refuses an unknown key kind; SigningSuiteForKey too
DI-101 | ✅ same | GoProofInteropTests jwtProof65 / jwtProof64kid; audit: compared with Go
DI-102 | ✅ same | GoProofInteropTests jwtProof65 / jwtProof64kid; audit: compared with Go
DI-103 | ✅ same | JsonMapBehaviourTests.JwtProof2020_IsBoundToItsDocument; audit: compared with Go
DI-104 | ✅ same | GoProofInteropTests jwtProof65 / jwtProof64kid; audit: compared with Go
DI-105 | ❌ differs | deliberate: .NET binds the token to the document (JsonMapBehaviourTests.JwtProof2020_*)
DI-106 | ✅ same | EcdsaSdTests W3C vectors
DI-107 | ✅ same | EcdsaSdTests W3C vectors
DI-108 | ✅ same | EcdsaSdTests W3C vectors
DI-109 | ✅ same | EcdsaSdTests W3C vectors
DI-110 | ✅ same | EcdsaSdTests W3C vectors
DI-111 | ✅ same | EcdsaSdTests W3C vectors
DI-112 | ✅ same | EcdsaSdTests.RoundTrip, GoProofInteropTests sd*; audit: compared with Go
DI-113 | ✅ same | .NET base proof with no pointers verified by Go (scratch run); audit: compared with Go
DI-114 | ✅ same | EcdsaSdTests.RoundTrip, GoProofInteropTests sd*; audit: compared with Go
DI-115 | ✅ same | JsonMapBehaviourTests.EcdsaSd_Refusals
DI-116 | ✅ same | JsonMapBehaviourTests.Signing_FailureLeavesTheDocumentUntouched
DI-117 | ✅ same | JsonMapBehaviourTests.Signing_FailureLeavesTheDocumentUntouched
DI-118 | ✅ same | CanonicalizerGoParityTests.Library_RejectsEmptyOutput
DI-119 | ✅ same | GoProofInteropTests.ChangedProofOption_IsRejected; audit: compared with Go
DI-120 | ✅ same | EcdsaSdTests, GoProofInteropTests sdDerived
DI-121 | ✅ same | EcdsaSdTests, GoProofInteropTests sdDerived
DI-122 | ✅ same | EcdsaSdTests, GoProofInteropTests sdDerived; audit: compared with Go
DI-123 | ✅ same | EcdsaSdTests, GoProofInteropTests sdDerived; audit: compared with Go
DI-124 | ✅ same | JsonMapBehaviourTests.EcdsaSd_Refusals; audit: compared with Go
DI-125 | ✅ same | JsonMapBehaviourTests.EcdsaSd_Refusals
DI-126 | ✅ same | JsonMapBehaviourTests.EcdsaSd_Refusals
DI-127 | ✅ same | JsonMapBehaviourTests.EcdsaSd_Refusals
DI-128 | ✅ same | GoProofInteropTests vpWithDerived; audit: compared with Go
DI-129 | ✅ same | EcdsaSdTests, GoProofInteropTests; audit: compared with Go
DI-130 | ✅ same | EcdsaSdTests, GoProofInteropTests; audit: compared with Go
DI-131 | ✅ same | JsonMapBehaviourTests.EcdsaSd_Refusals, EcdsaSdTests.VerifyProof_DroppedMandatoryStatement_Fails; audit: compared with Go
DI-132 | ✅ same | JsonMapBehaviourTests.EcdsaSd_Refusals, EcdsaSdTests.VerifyProof_DroppedMandatoryStatement_Fails; audit: compared with Go
DI-133 | ✅ same | EcdsaSdTests, GoProofInteropTests; audit: compared with Go
DI-134 | ✅ same | EcdsaSdTests, GoProofInteropTests; audit: compared with Go
DI-135 | ✅ same | GoProofInteropTests.ChangedProofOption_IsRejected(sdBase/sdSecpBase verificationMethod)
DI-136 | ✅ same | EcdsaSdTests, GoProofInteropTests; audit: compared with Go
DI-137 | ✅ same | EcdsaSdTests, GoProofInteropTests; audit: compared with Go
DI-138 | ✅ same | EcdsaSdTests, GoProofInteropTests
DI-139 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-140 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-141 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-142 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-143 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-144 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-145 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-146 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-147 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-148 | ❌ differs | deliberate (Go #190): a caller pointer without "/" is refused and all pointers are checked; stored ones are read as in v1.14.1
DI-149 | ❌ differs | deliberate (Go #190): a caller pointer without "/" is refused and all pointers are checked; stored ones are read as in v1.14.1
DI-150 | ✅ same | EcdsaSdTests.JsonPointer_SelectionRules, JsonMapBehaviourTests.JsonPointer_Selection; audit: compared with Go
DI-151 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-152 | ❌ differs | deliberate (Go #190): real null array items are kept; audit: compared with Go
DI-153 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-154 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-155 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests
DI-156 | ❌ differs | deliberate (Go #190): the error quotes 64 characters
DI-158 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-159 | ✅ same | EcdsaSdTests.Proofs_RefuseAPointerThatDoesNotMatch; audit: compared with Go
DI-160 | ❌ differs | deliberate (Go #190): verify and derive as Go; issuing with such pointers is refused
DI-161 | ✅ same | GoCanonTests.Strict_MatchesGo, GoCanonicalizeCasesTests, CanonicalizerGoParityTests; audit: compared with Go
DI-162 | ✅ same | GoCanonTests.Strict_MatchesGo, GoCanonicalizeCasesTests, CanonicalizerGoParityTests; audit: compared with Go
DI-163 | ✅ same | GoCanonTests.Strict_MatchesGo, GoCanonicalizeCasesTests, CanonicalizerGoParityTests; audit: compared with Go
DI-164 | ✅ same | GoCanonTests.Strict_MatchesGo, GoCanonicalizeCasesTests, CanonicalizerGoParityTests; audit: compared with Go
DI-165 | ✅ same | GoCanonTests.Strict_MatchesGo, GoCanonicalizeCasesTests, CanonicalizerGoParityTests; audit: compared with Go
DI-166 | ✅ same | GoCanonTests.Strict_MatchesGo, GoCanonicalizeCasesTests, CanonicalizerGoParityTests; audit: compared with Go
DI-167 | ✅ same | GoCanonTests.Strict_MatchesGo, GoCanonicalizeCasesTests, CanonicalizerGoParityTests; audit: compared with Go
DI-168 | ✅ same | GoCanonTests.Strict_MatchesGo, GoCanonicalizeCasesTests, CanonicalizerGoParityTests; audit: compared with Go
DI-169 | ✅ same | GoCanonTests.Strict_MatchesGo, GoCanonicalizeCasesTests, CanonicalizerGoParityTests; audit: compared with Go
DI-170 | ✅ same | GoCanonTests.Strict_MatchesGo, GoCanonicalizeCasesTests, CanonicalizerGoParityTests; audit: compared with Go
DI-171 | ✅ same | CanonicalizerTests.CanonicalizeWithoutProof_MatchesExpectedNQuads; audit: compared with Go
DI-172 | ✅ same | GoCanonTests.Strict_MatchesGo (pathological IRIs: see notes); audit: compared with Go
DI-173 | ✅ same | GoCanonTests.Strict_MatchesGo (pathological IRIs: see notes); audit: compared with Go
DI-174 | ✅ same | GoCanonTests.Strict_MatchesGo (pathological IRIs: see notes); audit: compared with Go
DI-175 | ✅ same | GoCanonTests.Strict_MatchesGo (pathological IRIs: see notes); audit: compared with Go
DI-176 | ✅ same | GoCanonTests.Strict_MatchesGo (pathological IRIs: see notes); audit: compared with Go
DI-177 | ✅ same | GoCanonTests.Strict_MatchesGo (pathological IRIs: see notes)
DI-178 | ✅ same | GoCanonTests.Strict_MatchesGo (pathological IRIs: see notes); audit: compared with Go
DI-179 | ✅ same | GoProofInteropTests.LegacyCanonicalization_MatchesGo, CanonicalizerGoParityTests; audit: compared with Go
DI-180 | ✅ same | GoProofInteropTests.LegacyCanonicalization_MatchesGo, CanonicalizerGoParityTests; audit: compared with Go
DI-181 | ✅ same | GoProofInteropTests.LegacyCanonicalization_MatchesGo, CanonicalizerGoParityTests; audit: compared with Go
DI-182 | ✅ same | GoProofInteropTests.LegacyCanonicalization_MatchesGo, CanonicalizerGoParityTests; audit: compared with Go
DI-183 | ✅ same | GoCanonTests.Urdna2015Suite_MatchesGo (62 inputs)
DI-184 | ✅ same | ProcessorBoundsTests; audit: compared with Go
DI-185 | ✅ same | ProcessorBoundsTests; audit: compared with Go
DI-186 | ✅ same | ProcessorBoundsTests; audit: compared with Go
DI-187 | ✅ same | ProcessorBoundsTests; audit: compared with Go
DI-188 | ✅ same | ProcessorBoundsTests; audit: compared with Go
DI-189 | ✅ same | ProcessorBoundsTests; audit: compared with Go
DI-190 | ✅ same | ProcessorBoundsTests
DI-191 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1)
DI-192 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1)
DI-193 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1)
DI-194 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1)
DI-195 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1)
DI-196 | ✅ same | EnvironmentProxyTests.DefaultGuardedClientsIgnoreTheEnvironmentProxy (document loader and digitalcredential clients; also checked by hand with HTTP_PROXY set). The DID resolver and status-list clients use the environment proxy, as Go's do
DI-197 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1)
DI-198 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1)
DI-199 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1)
DI-200 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1)
DI-201 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1)
DI-202 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1)
DI-203 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1)
DI-204 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1)
DI-205 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1)
DI-206 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1)
DI-207 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go)
DI-208 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go)
DI-209 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go)
DI-210 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go); audit: compared with Go
DI-211 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go); audit: compared with Go
DI-212 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go)
DI-213 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go)
DI-214 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go); audit: compared with Go
DI-215 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go); audit: compared with Go
DI-216 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go)
DI-217 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go)
DI-218 | ✅ same | GoProofInteropTests.VerifyJsonSignature_MatchesGo; audit: compared with Go
DI-219 | ✅ same | GoProofInteropTests.VerifyJsonSignature_MatchesGo; audit: compared with Go
DI-220 | ✅ same | GoProofInteropTests.VerifyJsonSignature_MatchesGo; audit: compared with Go
DI-221 | ✅ same | GoProofInteropTests.VerifyJsonSignature_MatchesGo; audit: compared with Go
DI-222 | ✅ same | GoProofInteropTests.VerifyJsonSignature_MatchesGo; audit: compared with Go
DI-223 | ✅ same | JsonMapBehaviourTests.RawVerifiers, JsonWebSignature2020_Refusals; audit: compared with Go
DI-224 | ✅ same | JsonMapBehaviourTests.RawVerifiers, JsonWebSignature2020_Refusals; audit: compared with Go
DI-225 | ✅ same | JsonMapBehaviourTests.RawVerifiers, JsonWebSignature2020_Refusals
DI-226 | ✅ same | JsonMapBehaviourTests.RawVerifiers, JsonWebSignature2020_Refusals
DI-227 | ✅ same | SchemaAndJcsTests
DI-228 | ✅ same | SchemaAndJcsTests
DI-229 | ✅ same | SchemaAndJcsTests
DI-230 | ✅ same | SchemaAndJcsTests
DI-231 | ❌ differs | deliberate: http(s) only through the SSRF-guarded fetcher; files and non-public hosts are never read (SchemaAndJcsTests)
DI-232 | ✅ same | SchemaAndJcsTests
DI-233 | ✅ same | VcContentAndOptionTests.SchemaValidation_* (custom loader; library is JsonSchema.Net, not gojsonschema); audit: compared with Go
DI-234 | ✅ same | VcContentAndOptionTests.SchemaValidation_* (custom loader; library is JsonSchema.Net, not gojsonschema); audit: compared with Go
DI-235 | ✅ same | Rfc8785Tests, SchemaAndJcsTests.Jcs_Leftovers (hex floats and digit underscores stay rejected); audit: compared with Go
DI-236 | ✅ same | Rfc8785Tests, SchemaAndJcsTests.Jcs_Leftovers (hex floats and digit underscores stay rejected); audit: compared with Go
DI-237 | ✅ same | Rfc8785Tests, SchemaAndJcsTests.Jcs_Leftovers (hex floats and digit underscores stay rejected); audit: compared with Go
DI-238 | ✅ same | Rfc8785Tests, SchemaAndJcsTests.Jcs_Leftovers (hex floats and digit underscores stay rejected); audit: compared with Go
DI-239 | ✅ same | Rfc8785Tests, SchemaAndJcsTests.Jcs_Leftovers (hex floats and digit underscores stay rejected); audit: compared with Go
DI-240 | ✅ same | Rfc8785Tests, SchemaAndJcsTests.Jcs_Leftovers (hex floats and digit underscores stay rejected); audit: compared with Go
DI-241 | ✅ same | Rfc8785Tests, SchemaAndJcsTests.Jcs_Leftovers (hex floats and digit underscores stay rejected); audit: compared with Go
DI-242 | ✅ same | manual run with Go's examples/interop/verify.mjs and digitalbazaar/vc 7ddb985: a .NET-issued credential (inline context, numeric claim) verified; a changed claim did not
DI-243 | ✅ same | Example/W3cVcApi. w3c/vc-di-ecdsa-test-suite 94dca21, P-256, VC 2.0, same totals as Go's server: ecdsa-rdfc-2019 42/42, ecdsa-sd-2023 47/47 (interop block off: it needs a third-party holder). Its /verify checks proofs only, as Go's; with JsonCredential.Verify the W3C vectors with an https issuer are refused (rdfc 41/42)
DI-245 | N/A | vccontract example, module 10

Totals: 281 IDs; ❌ differs 9, ✅ same 268, N/A 2, ⚠️ unverified 2. Compared with Go in the audit: 172.

## Notes: differences that have no case ID

JSON-LD expansion, context processing and compaction are a port of json-gold v0.7.0 (Processor/JsonLd*.cs);
dotNetRDF is gone and credentials/v2 is Go's file again. What still differs, all found by fuzzing both sides:

- Strict canonicalization refuses what Go leaves out of the signed bytes: a property under a blank node label, an
  IRI json-gold drops, and any error inside the value of @set / @list (json-gold swallows it). Upstream bypass.
- An @json value that is an array, null or a non-JSON string is refused. Go signs a fixed error text instead of
  the value, so Go does not protect it at all. Upstream bug; such Go credentials do not verify here.
- A @base that is not `scheme://authority...` in URL-safe ASCII is refused. Compaction leaves IRIs absolute
  where Go makes them relative to @base (same statements).
- A number of 2^63 gives xsd:double, as Go on amd64 (Go on arm64 gives xsd:integer). -0.0 typed xsd:double
  loses its sign in the strict path.
- ecdsa-sd-2023 keeps json-gold's N-Quads unescape bug for byte parity: a literal containing a backslash escape
  sequence gives a derived proof that neither Go nor .NET can verify.
- Go is not deterministic for interchangeable blank nodes (it can reject its own ecdsa-sd proof); .NET is.
- A chain of more than 100 nested remote contexts is refused (Go stops at 1024 loads).
- credentialSchema: formats follow gojsonschema; email is a subset of net/mail (no comments), a number beyond
  decimal range is refused, and an empty anyOf / enum is refused.
