# Module 4: Proofs and canonicalization

ID | status | test or reason
---|---|---
DI-A01 | ❌ differs | same JSON value, not same bytes: Go ToJSON sorts keys and writes non-ASCII raw (serialization, owned by VC/VP wiring)
DI-A02 | ✅ same | JsonMapBehaviourTests.Signing_*; .NET-signed documents verified by Go
DI-A03 | ✅ same | JsonMapBehaviourTests.Signing_*; .NET-signed documents verified by Go
DI-A04 | ✅ same | JsonMapBehaviourTests.Secp256k1_*; Go accepts the .NET proof
DI-A05 | ✅ same | JsonMap.AddJwsProof; Go accepts RS*/PS*/ES256
DI-A06 | ✅ same | JsonMap.AddEcdsaSdBaseProof / DeriveEcdsaSd; Go verifies both, and derives from a .NET base
DI-A07 | ✅ same | JsonMap.AddEcdsaSdBaseProof / DeriveEcdsaSd; Go verifies both, and derives from a .NET base
DI-A08 | ✅ same | JsonMapBehaviourTests.ExternalSigning
DI-A09 | ✅ same | JsonMapBehaviourTests.ExternalSigning
DI-A10 | ✅ same | JsonMapBehaviourTests.Dispatch, ProofObject_RoundTripsEveryMember
DI-A11 | ✅ same | JsonMapBehaviourTests.Dispatch, ProofObject_RoundTripsEveryMember
DI-A12 | ✅ same | GoProofInteropTests.W3cEcdsaRdfcVector
DI-A13 | ✅ same | GoProofInteropTests.Digests_MatchGo
DI-A14 | ✅ same | JsonMapBehaviourTests.Dispatch
DI-A15 | ✅ same | JsonMapBehaviourTests.SuiteFollowsTheKey
DI-A16 | ✅ same | JsonMapBehaviourTests.DidFromFieldAndSignerDid
DI-A18 | ✅ same | constants on JsonMap
DI-A19 | ✅ same | JsonMap/JsonProof; JsonMapBehaviourTests.ProofObject_RoundTripsEveryMember
DI-A20 | ✅ same | EcdsaSdTests (W3C vectors), GoProofInteropTests
DI-A21 | ✅ same | EcdsaSdTests (W3C vectors), GoProofInteropTests
DI-A22 | ✅ same | EcdsaSdTests (W3C vectors), GoProofInteropTests
DI-A23 | ✅ same | EcdsaSdTests (W3C vectors), GoProofInteropTests
DI-A24 | ✅ same | Crypto/Secp256k1; GoProofInteropTests.VerifyJsonSignature_MatchesGo
DI-A25 | ✅ same | Crypto/Secp256k1; GoProofInteropTests.VerifyJsonSignature_MatchesGo
DI-A26 | ✅ same | EcdsaRawVerifier / EcdsaKeyVerifier; JsonMapBehaviourTests.RawVerifiers (VerifyKeyPairFromHex also tolerates 0x)
DI-A27 | ✅ same | EcdsaRawVerifier / EcdsaKeyVerifier; JsonMapBehaviourTests.RawVerifiers (VerifyKeyPairFromHex also tolerates 0x)
DI-A28 | ✅ same | EcdsaRawVerifier / EcdsaKeyVerifier; JsonMapBehaviourTests.RawVerifiers (VerifyKeyPairFromHex also tolerates 0x)
DI-A29 | ✅ same | Crypto/RsaJwsVerifier; GoProofInteropTests jwsRS*/jwsPS* (Go max-salt PSS)
DI-A30 | ✅ same | through JsonMap.VerifyProof only, with the added document binding
DI-A31 | ✅ same | GoCanonTests, EcdsaSdTests
DI-A32 | ✅ same | GoCanonTests, EcdsaSdTests
DI-A33 | ✅ same | Canonicalizer.CanonicalizeDocument; GoProofInteropTests.LegacyCanonicalization_MatchesGo
DI-A34 | ✅ same | SdJsonLd; JsonMapBehaviourTests.Canonicalizers_HandleHostileShapes
DI-A35 | ✅ same | ProcessorBoundsTests
DI-A36 | ✅ same | ProcessorBoundsTests
DI-A37 | N/A | no consumer in Go
DI-A38 | ✅ same | VcContentAndOptionTests.SchemaValidation_*
DI-A39 | ✅ same | DidV2/Rfc8785 (Transform(byte[]), NumberToJson now public)
DI-001 | ✅ same | JsonMapBehaviourTests.Signing_WritesTheWireShape_AndAppendsToAProofSet
DI-002 | ✅ same | GoProofInteropTests.W3cEcdsaRdfcVector
DI-003 | ✅ same | GoProofInteropTests.GoSignedDocument_Verifies(rdfcExtra), ChangedProofOption_IsRejected
DI-004 | ✅ same | GoProofInteropTests.GoSignedDocument_Verifies(rdfcExtra), ChangedProofOption_IsRejected
DI-005 | ✅ same | JsonMapBehaviourTests.Signing_WritesTheWireShape_AndAppendsToAProofSet
DI-006 | ✅ same | JsonMapBehaviourTests.Signing_WritesTheWireShape_AndAppendsToAProofSet
DI-007 | ✅ same | JsonMapBehaviourTests.ProofConfiguration_NeedsAContext
DI-008 | ✅ same | JsonMapBehaviourTests.Signing_CompletesTheContextOnce
DI-009 | ✅ same | JsonMapBehaviourTests.Signing_CompletesTheContextOnce
DI-010 | ✅ same | JsonMapBehaviourTests.Signing_CompletesTheContextOnce
DI-011 | ✅ same | JsonMapBehaviourTests.Signing_CompletesTheContextOnce
DI-012 | ✅ same | JsonMapBehaviourTests.Signing_CompletesTheContextOnce
DI-013 | ✅ same | JsonMapBehaviourTests.Signing_FailureLeavesTheDocumentUntouched
DI-014 | ✅ same | JsonMapBehaviourTests.Signing_FailureLeavesTheDocumentUntouched
DI-015 | ✅ same | JsonMapBehaviourTests.Signing_FailureLeavesTheDocumentUntouched
DI-016 | ✅ same | JsonMapBehaviourTests.Signing_FailureLeavesTheDocumentUntouched
DI-017 | ✅ same | P256SignerTests
DI-018 | ✅ same | JsonMapBehaviourTests.Signing_WritesTheWireShape_AndAppendsToAProofSet
DI-019 | ✅ same | GoProofInteropTests.W3cEcdsaRdfcVector
DI-020 | ✅ same | GoProofInteropTests.W3cEcdsaRdfcVector
DI-021 | ✅ same | GoProofInteropTests.ChangedProofOption_IsRejected, TamperedBody_IsRejected
DI-022 | ✅ same | GoProofInteropTests.ChangedProofOption_IsRejected, TamperedBody_IsRejected
DI-023 | ✅ same | GoProofInteropTests.ChangedProofOption_IsRejected, TamperedBody_IsRejected
DI-024 | ✅ same | GoProofInteropTests.ChangedProofOption_IsRejected, TamperedBody_IsRejected
DI-025 | ✅ same | GoProofInteropTests.ChangedProofOption_IsRejected, TamperedBody_IsRejected
DI-026 | ✅ same | JsonMapBehaviourTests.EcdsaRdfc_ProofValueForms
DI-027 | ✅ same | JsonMapBehaviourTests.EcdsaRdfc_ProofValueForms (secp256k1; a P-384 VM already fails in VerificationMethodMaterial)
DI-028 | ✅ same | JsonMapBehaviourTests.EcdsaRdfc_ProofValueForms
DI-029 | ✅ same | GoProofInteropTests legacyP256/legacySecp (a P-384 legacy key is not parsed by VerificationMethodMaterial, owned by common)
DI-030 | ✅ same | JsonMapBehaviourTests.RevokedKey_IsRejectedByEverySuite
DI-031 | ✅ same | JsonMapBehaviourTests.Dispatch
DI-032 | ✅ same | JsonMapBehaviourTests.Dispatch
DI-033 | ✅ same | JsonMapBehaviourTests.Dispatch
DI-034 | ✅ same | JsonMapBehaviourTests.Dispatch
DI-035 | ✅ same | GoProofInteropTests.GoSignedDocument_Verifies(proofSet), JsonMapBehaviourTests.Dispatch
DI-036 | ✅ same | GoProofInteropTests.GoSignedDocument_Verifies(proofSet), JsonMapBehaviourTests.Dispatch
DI-037 | ✅ same | JsonMapBehaviourTests.Dispatch
DI-038 | ✅ same | JsonMapBehaviourTests.Dispatch
DI-039 | ✅ same | JsonMapBehaviourTests.Dispatch
DI-040 | ✅ same | JsonMapBehaviourTests.Dispatch
DI-041 | ✅ same | JsonMapBehaviourTests.DidFromFieldAndSignerDid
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
DI-052 | ✅ same | JsonMapBehaviourTests.ProofObject_RoundTripsEveryMember (unlike Go, keys are matched case-sensitively)
DI-053 | ✅ same | JsonMapBehaviourTests.ProofObject_RoundTripsEveryMember (unlike Go, keys are matched case-sensitively)
DI-054 | ✅ same | JsonMapBehaviourTests.ProofObject_RoundTripsEveryMember (unlike Go, keys are matched case-sensitively)
DI-055 | ✅ same | JsonMapBehaviourTests.ProofObject_RoundTripsEveryMember (unlike Go, keys are matched case-sensitively)
DI-056 | ✅ same | JsonMapBehaviourTests.ProofObject_RoundTripsEveryMember (unlike Go, keys are matched case-sensitively)
DI-057 | ✅ same | JsonMapBehaviourTests.PurposeAndRevocation
DI-058 | ✅ same | JsonMapBehaviourTests.PurposeAndRevocation
DI-059 | ✅ same | JsonMapBehaviourTests.PurposeAndRevocation
DI-060 | ✅ same | JsonMapBehaviourTests.PurposeAndRevocation
DI-061 | ✅ same | JsonMapBehaviourTests.PurposeAndRevocation
DI-062 | ✅ same | JsonMapBehaviourTests.PurposeAndRevocation
DI-063 | ✅ same | JsonMapBehaviourTests.PurposeAndRevocation
DI-064 | ✅ same | JsonMapBehaviourTests.PurposeAndRevocation
DI-065 | ✅ same | JsonMapBehaviourTests.PurposeAndRevocation
DI-066 | ✅ same | JsonMapBehaviourTests.PurposeAndRevocation
DI-067 | ✅ same | JsonMapBehaviourTests.SuiteFollowsTheKey
DI-068 | ✅ same | JsonMapBehaviourTests.Secp256k1_WireFormatAndLowS
DI-069 | ✅ same | GoProofInteropTests secp (Go-signed) and ChangedProofOption_IsRejected
DI-070 | ✅ same | JsonMapBehaviourTests.Secp256k1_WireFormatAndLowS
DI-071 | ✅ same | JsonMapBehaviourTests.Secp256k1_WireFormatAndLowS
DI-072 | ✅ same | JsonMapBehaviourTests.Secp256k1_VerificationIsStrict
DI-073 | ✅ same | JsonMapBehaviourTests.Secp256k1_VerificationIsStrict
DI-074 | ✅ same | JsonMapBehaviourTests.Secp256k1_VerificationIsStrict
DI-075 | ✅ same | JsonMapBehaviourTests.Secp256k1_VerificationIsStrict
DI-076 | ✅ same | JsonMapBehaviourTests.Secp256k1_VerificationIsStrict
DI-077 | ✅ same | JsonMapBehaviourTests.Secp256k1_VerificationIsStrict
DI-078 | ✅ same | GoProofInteropTests secp (Go-signed) and ChangedProofOption_IsRejected
DI-079 | ✅ same | GoProofInteropTests secp (Go-signed) and ChangedProofOption_IsRejected
DI-080 | ✅ same | JsonMapBehaviourTests.Secp256k1_VerificationIsStrict
DI-081 | ✅ same | JsonMapBehaviourTests.Secp256k1_SigningRefusals, Signing_FailureLeavesTheDocumentUntouched
DI-082 | ✅ same | JsonMapBehaviourTests.Secp256k1_SigningRefusals, Signing_FailureLeavesTheDocumentUntouched
DI-083 | ✅ same | curve compared by order N
DI-084 | ✅ same | JsonMapBehaviourTests.Secp256k1_WireFormatAndLowS
DI-085 | ✅ same | JsonMapBehaviourTests.Secp256k1_SigningRefusals, Signing_FailureLeavesTheDocumentUntouched
DI-086 | ✅ same | JsonMapBehaviourTests.Secp256k1_SigningRefusals, Signing_FailureLeavesTheDocumentUntouched
DI-087 | ✅ same | JsonMapBehaviourTests.Secp256k1_SigningRefusals, Signing_FailureLeavesTheDocumentUntouched
DI-088 | ✅ same | GoProofInteropTests.Secp256k1SuiteContext_MatchesGo
DI-089 | ✅ same | GoProofInteropTests.Secp256k1SuiteContext_MatchesGo
DI-090 | ✅ same | JsonMapBehaviourTests.Secp256k1_SigningRefusals, Signing_FailureLeavesTheDocumentUntouched
DI-091 | ✅ same | GoProofInteropTests jws* (both directions with Go)
DI-092 | ✅ same | GoProofInteropTests jws* (both directions with Go)
DI-093 | ✅ same | GoProofInteropTests jws* (both directions with Go)
DI-094 | ✅ same | GoProofInteropTests jws* (both directions with Go)
DI-095 | ✅ same | GoProofInteropTests jws* (both directions with Go)
DI-096 | ✅ same | GoProofInteropTests jws* (both directions with Go)
DI-097 | ✅ same | JsonMapBehaviourTests.JsonWebSignature2020_Refusals
DI-098 | ✅ same | JsonMapBehaviourTests.JsonWebSignature2020_Refusals
DI-099 | ✅ same | JsonMapBehaviourTests.JsonWebSignature2020_Refusals
DI-100 | ✅ same | VC/VP AddProofByKey refuses an unknown key kind; SigningSuiteForKey too
DI-101 | ✅ same | GoProofInteropTests jwtProof65 / jwtProof64kid
DI-102 | ✅ same | GoProofInteropTests jwtProof65 / jwtProof64kid
DI-103 | ✅ same | JsonMapBehaviourTests.JwtProof2020_IsBoundToItsDocument
DI-104 | ✅ same | GoProofInteropTests jwtProof65 / jwtProof64kid
DI-105 | ❌ differs | deliberate: .NET binds the token to the document (JsonMapBehaviourTests.JwtProof2020_*)
DI-106 | ✅ same | EcdsaSdTests W3C vectors
DI-107 | ✅ same | EcdsaSdTests W3C vectors
DI-108 | ✅ same | EcdsaSdTests W3C vectors
DI-109 | ✅ same | EcdsaSdTests W3C vectors
DI-110 | ✅ same | EcdsaSdTests W3C vectors
DI-111 | ✅ same | EcdsaSdTests W3C vectors
DI-112 | ✅ same | EcdsaSdTests.RoundTrip, GoProofInteropTests sd*
DI-113 | ✅ same | .NET base proof with no pointers verified by Go (scratch run)
DI-114 | ✅ same | EcdsaSdTests.RoundTrip, GoProofInteropTests sd*
DI-115 | ✅ same | JsonMapBehaviourTests.EcdsaSd_Refusals
DI-116 | ✅ same | JsonMapBehaviourTests.Signing_FailureLeavesTheDocumentUntouched
DI-117 | ✅ same | JsonMapBehaviourTests.Signing_FailureLeavesTheDocumentUntouched
DI-118 | ✅ same | CanonicalizerGoParityTests.Library_RejectsEmptyOutput
DI-119 | ✅ same | GoProofInteropTests.ChangedProofOption_IsRejected
DI-120 | ✅ same | EcdsaSdTests, GoProofInteropTests sdDerived
DI-121 | ✅ same | EcdsaSdTests, GoProofInteropTests sdDerived
DI-122 | ✅ same | EcdsaSdTests, GoProofInteropTests sdDerived
DI-123 | ✅ same | EcdsaSdTests, GoProofInteropTests sdDerived
DI-124 | ✅ same | JsonMapBehaviourTests.EcdsaSd_Refusals
DI-125 | ✅ same | JsonMapBehaviourTests.EcdsaSd_Refusals
DI-126 | ✅ same | JsonMapBehaviourTests.EcdsaSd_Refusals
DI-127 | ✅ same | JsonMapBehaviourTests.EcdsaSd_Refusals
DI-128 | ✅ same | GoProofInteropTests vpWithDerived
DI-129 | ✅ same | EcdsaSdTests, GoProofInteropTests
DI-130 | ✅ same | EcdsaSdTests, GoProofInteropTests
DI-131 | ✅ same | JsonMapBehaviourTests.EcdsaSd_Refusals, EcdsaSdTests.VerifyProof_DroppedMandatoryStatement_Fails
DI-132 | ✅ same | JsonMapBehaviourTests.EcdsaSd_Refusals, EcdsaSdTests.VerifyProof_DroppedMandatoryStatement_Fails
DI-133 | ✅ same | EcdsaSdTests, GoProofInteropTests
DI-134 | ✅ same | EcdsaSdTests, GoProofInteropTests
DI-135 | ✅ same | GoProofInteropTests.ChangedProofOption_IsRejected(sdBase/sdSecpBase verificationMethod)
DI-136 | ✅ same | EcdsaSdTests, GoProofInteropTests
DI-137 | ✅ same | EcdsaSdTests, GoProofInteropTests
DI-138 | ✅ same | EcdsaSdTests, GoProofInteropTests
DI-139 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests
DI-140 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests
DI-141 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests
DI-142 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests
DI-143 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests
DI-144 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests
DI-145 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests
DI-146 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests
DI-147 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests
DI-148 | ❌ differs | deliberate (Go #190): a caller pointer without "/" is refused and all pointers are checked; stored ones are read as in v1.14.1
DI-149 | ❌ differs | deliberate (Go #190): a caller pointer without "/" is refused and all pointers are checked; stored ones are read as in v1.14.1
DI-150 | ✅ same | EcdsaSdTests.JsonPointer_SelectionRules, JsonMapBehaviourTests.JsonPointer_Selection
DI-151 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests
DI-152 | ❌ differs | deliberate (Go #190): real null array items are kept
DI-153 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests
DI-154 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests
DI-155 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests
DI-156 | ❌ differs | deliberate (Go #190): the error quotes 64 characters
DI-158 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests
DI-159 | ✅ same | EcdsaSdTests.Proofs_RefuseAPointerThatDoesNotMatch
DI-160 | ❌ differs | deliberate (Go #190): verify and derive as Go; issuing with such pointers is refused
DI-161 | ✅ same | GoCanonTests.Strict_MatchesGo, GoCanonicalizeCasesTests, CanonicalizerGoParityTests
DI-162 | ✅ same | GoCanonTests.Strict_MatchesGo, GoCanonicalizeCasesTests, CanonicalizerGoParityTests
DI-163 | ✅ same | GoCanonTests.Strict_MatchesGo, GoCanonicalizeCasesTests, CanonicalizerGoParityTests
DI-164 | ✅ same | GoCanonTests.Strict_MatchesGo, GoCanonicalizeCasesTests, CanonicalizerGoParityTests
DI-165 | ✅ same | GoCanonTests.Strict_MatchesGo, GoCanonicalizeCasesTests, CanonicalizerGoParityTests
DI-166 | ✅ same | GoCanonTests.Strict_MatchesGo, GoCanonicalizeCasesTests, CanonicalizerGoParityTests
DI-167 | ✅ same | GoCanonTests.Strict_MatchesGo, GoCanonicalizeCasesTests, CanonicalizerGoParityTests
DI-168 | ✅ same | GoCanonTests.Strict_MatchesGo, GoCanonicalizeCasesTests, CanonicalizerGoParityTests
DI-169 | ✅ same | GoCanonTests.Strict_MatchesGo, GoCanonicalizeCasesTests, CanonicalizerGoParityTests
DI-170 | ✅ same | GoCanonTests.Strict_MatchesGo, GoCanonicalizeCasesTests, CanonicalizerGoParityTests
DI-171 | ✅ same | CanonicalizerTests.CanonicalizeWithoutProof_MatchesExpectedNQuads
DI-172 | ✅ same | GoCanonTests.Strict_MatchesGo (pathological IRIs: see notes)
DI-173 | ✅ same | GoCanonTests.Strict_MatchesGo (pathological IRIs: see notes)
DI-174 | ✅ same | GoCanonTests.Strict_MatchesGo (pathological IRIs: see notes)
DI-175 | ✅ same | GoCanonTests.Strict_MatchesGo (pathological IRIs: see notes)
DI-176 | ✅ same | GoCanonTests.Strict_MatchesGo (pathological IRIs: see notes)
DI-177 | ✅ same | GoCanonTests.Strict_MatchesGo (pathological IRIs: see notes)
DI-178 | ✅ same | GoCanonTests.Strict_MatchesGo (pathological IRIs: see notes)
DI-179 | ✅ same | GoProofInteropTests.LegacyCanonicalization_MatchesGo, CanonicalizerGoParityTests
DI-180 | ✅ same | GoProofInteropTests.LegacyCanonicalization_MatchesGo, CanonicalizerGoParityTests
DI-181 | ✅ same | GoProofInteropTests.LegacyCanonicalization_MatchesGo, CanonicalizerGoParityTests
DI-182 | ✅ same | GoProofInteropTests.LegacyCanonicalization_MatchesGo, CanonicalizerGoParityTests
DI-183 | ✅ same | GoCanonTests.Urdna2015Suite_MatchesGo (62 inputs)
DI-184 | ✅ same | ProcessorBoundsTests
DI-185 | ✅ same | ProcessorBoundsTests
DI-186 | ✅ same | ProcessorBoundsTests
DI-187 | ✅ same | ProcessorBoundsTests
DI-188 | ✅ same | ProcessorBoundsTests
DI-189 | ✅ same | ProcessorBoundsTests
DI-190 | ✅ same | ProcessorBoundsTests
DI-191 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1)
DI-192 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1)
DI-193 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1)
DI-194 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1)
DI-195 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1)
DI-196 | ⚠️ unverified | UseProxy=false in the default handler; no test (none in Go either)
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
DI-210 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go)
DI-211 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go)
DI-212 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go)
DI-213 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go)
DI-214 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go)
DI-215 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go)
DI-216 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go)
DI-217 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go)
DI-218 | ✅ same | GoProofInteropTests.VerifyJsonSignature_MatchesGo
DI-219 | ✅ same | GoProofInteropTests.VerifyJsonSignature_MatchesGo
DI-220 | ✅ same | GoProofInteropTests.VerifyJsonSignature_MatchesGo
DI-221 | ✅ same | GoProofInteropTests.VerifyJsonSignature_MatchesGo
DI-222 | ✅ same | GoProofInteropTests.VerifyJsonSignature_MatchesGo
DI-223 | ✅ same | JsonMapBehaviourTests.RawVerifiers, JsonWebSignature2020_Refusals
DI-224 | ✅ same | JsonMapBehaviourTests.RawVerifiers, JsonWebSignature2020_Refusals
DI-225 | ✅ same | JsonMapBehaviourTests.RawVerifiers, JsonWebSignature2020_Refusals
DI-226 | ✅ same | JsonMapBehaviourTests.RawVerifiers, JsonWebSignature2020_Refusals
DI-227 | ✅ same | SchemaAndJcsTests
DI-228 | ✅ same | SchemaAndJcsTests
DI-229 | ✅ same | SchemaAndJcsTests
DI-230 | ✅ same | SchemaAndJcsTests
DI-231 | ❌ differs | deliberate: http(s) only through the SSRF-guarded fetcher; files and non-public hosts are never read (SchemaAndJcsTests)
DI-232 | ✅ same | SchemaAndJcsTests
DI-233 | ✅ same | VcContentAndOptionTests.SchemaValidation_* (custom loader; library is JsonSchema.Net, not gojsonschema)
DI-234 | ✅ same | VcContentAndOptionTests.SchemaValidation_* (custom loader; library is JsonSchema.Net, not gojsonschema)
DI-235 | ✅ same | Rfc8785Tests, SchemaAndJcsTests.Jcs_Leftovers (hex floats and digit underscores stay rejected)
DI-236 | ✅ same | Rfc8785Tests, SchemaAndJcsTests.Jcs_Leftovers (hex floats and digit underscores stay rejected)
DI-237 | ✅ same | Rfc8785Tests, SchemaAndJcsTests.Jcs_Leftovers (hex floats and digit underscores stay rejected)
DI-238 | ✅ same | Rfc8785Tests, SchemaAndJcsTests.Jcs_Leftovers (hex floats and digit underscores stay rejected)
DI-239 | ✅ same | Rfc8785Tests, SchemaAndJcsTests.Jcs_Leftovers (hex floats and digit underscores stay rejected)
DI-240 | ✅ same | Rfc8785Tests, SchemaAndJcsTests.Jcs_Leftovers (hex floats and digit underscores stay rejected)
DI-241 | ✅ same | Rfc8785Tests, SchemaAndJcsTests.Jcs_Leftovers (hex floats and digit underscores stay rejected)
DI-242 | ⚠️ unverified | @digitalbazaar/vc harness not run; checked against Go and the W3C vectors
DI-243 | ❌ differs | no VC API example server in the .NET repo
DI-245 | N/A | vccontract example, module 10

Totals: 281 IDs; ❌ differs 9, ✅ same 265, N/A 2, ⚠️ unverified 5

## Notes: differences that have no case ID

- Strict canonicalization refuses anything RDF conversion would drop. Go v1.14.1 drops it silently, so claims added under a term mapped to a blank node label (`{"role":"_:x"}`) still verify in Go. This is an upstream signature bypass.
- Expansion is dotNetRDF's. For pathological IRIs (a space or a second "#" in a type or predicate used with @vocab, control characters, unusual datatype IRIs) it refuses or expands differently from json-gold. None leaves a value out of the signed bytes.
- Expansion of very large arrays is slow in dotNetRDF (about 6 s for 4000 values under one property).
- ecdsa-sd-2023 keeps json-gold's N-Quads unescape bug for byte parity: a literal containing a backslash escape sequence gives a derived proof that neither Go nor .NET can verify.
- Remote contexts get a document URL only when they reference another context, so a context that both references another and repeats a protected term still fails here.
