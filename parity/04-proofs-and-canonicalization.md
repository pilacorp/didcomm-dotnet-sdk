# Module 4: Proofs and canonicalization

ID | status | test or reason
---|---|---
DI-A01 | ✅ same | GoJsonMapTests.ToJson_WritesGosBytes: bytes pinned from Go v1.14.1; verify34: compared with Go
DI-A02 | ✅ same | JsonMapBehaviourTests.Signing_*; .NET-signed documents verified by Go; audit: compared with Go
DI-A03 | ✅ same | JsonMapBehaviourTests.Signing_*; .NET-signed documents verified by Go; audit: compared with Go
DI-A04 | ✅ same | JsonMapBehaviourTests.Secp256k1_*; Go accepts the .NET proof; audit: compared with Go
DI-A05 | ✅ same | JsonMap.AddJwsProof(ISignerProvider, ...) takes the signer's algorithm; Verify34Tests.JwsProof_TakesTheSignersAlgorithm; verify34: compared with Go
DI-A06 | ✅ same | JsonMap.AddEcdsaSdBaseProof / DeriveEcdsaSd; Go verifies both, and derives from a .NET base; audit: compared with Go
DI-A07 | ✅ same | JsonMap.AddEcdsaSdBaseProof / DeriveEcdsaSd; Go verifies both, and derives from a .NET base; audit: compared with Go
DI-A08 | ✅ same | JsonMapBehaviourTests.ExternalSigning; verify34: compared with Go
DI-A09 | ✅ same | JsonMapBehaviourTests.ExternalSigning; verify34: compared with Go
DI-A10 | ✅ same | JsonMapBehaviourTests.Dispatch, ProofObject_RoundTripsEveryMember; audit: compared with Go
DI-A11 | ✅ same | JsonMapBehaviourTests.Dispatch, ProofObject_RoundTripsEveryMember; audit: compared with Go
DI-A12 | ✅ same | GoProofInteropTests.W3cEcdsaRdfcVector; verify34: compared with Go
DI-A13 | ✅ same | GoProofInteropTests.Digests_MatchGo; audit: compared with Go
DI-A14 | ✅ same | JsonMapBehaviourTests.Dispatch; verify34: compared with Go
DI-A15 | ✅ same | JsonMapBehaviourTests.SuiteFollowsTheKey; verify34: compared with Go
DI-A16 | ✅ same | JsonMapBehaviourTests.DidFromFieldAndSignerDid; verify34: compared with Go
DI-A18 | ✅ same | constants on JsonMap; verify34: compared with Go
DI-A19 | ✅ same | JsonMap/JsonProof; JsonMapBehaviourTests.ProofObject_RoundTripsEveryMember; audit: compared with Go
DI-A20 | ✅ same | EcdsaSdTests (W3C vectors), GoProofInteropTests; audit: compared with Go
DI-A21 | ✅ same | EcdsaSdTests (W3C vectors), GoProofInteropTests; audit: compared with Go
DI-A22 | ✅ same | EcdsaSdTests (W3C vectors), GoProofInteropTests; audit: compared with Go
DI-A23 | ✅ same | EcdsaSdTests (W3C vectors), GoProofInteropTests; verify34: compared with Go
DI-A24 | ✅ same | Crypto/Secp256k1; GoProofInteropTests.VerifyJsonSignature_MatchesGo; audit: compared with Go
DI-A25 | ✅ same | Crypto/Secp256k1; GoProofInteropTests.VerifyJsonSignature_MatchesGo; audit: compared with Go
DI-A26 | ✅ same | EcdsaRawVerifier / EcdsaKeyVerifier; JsonMapBehaviourTests.RawVerifiers (VerifyKeyPairFromHex also tolerates 0x); audit: compared with Go
DI-A27 | ✅ same | EcdsaKeyVerifier takes bare hex as Go; GoAuditCommonTests; audit: compared with Go
DI-A28 | ✅ same | EcdsaRawVerifier / EcdsaKeyVerifier; Verify34Tests.RawVerify_CountsTheLeftmost32BytesOfALongerDigest (an empty digest is false; Go panics on secp256k1); verify34: compared with Go
DI-A29 | ✅ same | Crypto/RsaJwsVerifier; GoProofInteropTests jwsRS*/jwsPS* (Go max-salt PSS); audit: compared with Go
DI-A30 | ✅ same | through JsonMap.VerifyProof only, with the added document binding; audit: compared with Go
DI-A31 | ✅ same | GoCanonTests, EcdsaSdTests; audit: compared with Go
DI-A32 | ✅ same | GoCanonTests, EcdsaSdTests; audit: compared with Go
DI-A33 | ✅ same | Canonicalizer.CanonicalizeDocument (the lenient Hash() form; Go main #236 adds CanonicalizeDocumentLossless, lossless: true, for legacy hex and JWS2020: LegacyLosslessTests, GoJsonLdTests "lossless" column); GoProofInteropTests.LegacyCanonicalization_MatchesGo; audit: compared with Go
DI-A34 | ✅ same | SdJsonLd; JsonMapBehaviourTests.Canonicalizers_HandleHostileShapes; audit: compared with Go
DI-A35 | ✅ same | ProcessorBoundsTests; verify34: compared with Go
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
DI-008 | ✅ same | JsonMapBehaviourTests.Signing_CompletesTheContextOnce; verify34: compared with Go
DI-009 | ✅ same | JsonMapBehaviourTests.Signing_CompletesTheContextOnce; verify34: compared with Go
DI-010 | ✅ same | JsonMapBehaviourTests.Signing_CompletesTheContextOnce; audit: compared with Go
DI-011 | ✅ same | JsonMapBehaviourTests.Signing_CompletesTheContextOnce; audit: compared with Go
DI-012 | ✅ same | JsonMapBehaviourTests.Signing_CompletesTheContextOnce; verify34: compared with Go
DI-013 | ✅ same | JsonMapBehaviourTests.Signing_FailureLeavesTheDocumentUntouched; verify34: compared with Go
DI-014 | ✅ same | JsonMapBehaviourTests.Signing_FailureLeavesTheDocumentUntouched; verify34: compared with Go
DI-015 | ✅ same | JsonMapBehaviourTests.Signing_FailureLeavesTheDocumentUntouched; verify34: compared with Go
DI-016 | ✅ same | JsonMapBehaviourTests.Signing_FailureLeavesTheDocumentUntouched; verify34: compared with Go
DI-017 | ✅ same | P256SignerTests; verify34: compared with Go
DI-018 | ✅ same | JsonMapBehaviourTests.Signing_WritesTheWireShape_AndAppendsToAProofSet; audit: compared with Go
DI-019 | ✅ same | GoProofInteropTests.W3cEcdsaRdfcVector; verify34: compared with Go
DI-020 | ✅ same | GoProofInteropTests.W3cEcdsaRdfcVector; audit: compared with Go
DI-021 | ✅ same | GoProofInteropTests.ChangedProofOption_IsRejected, TamperedBody_IsRejected; audit: compared with Go
DI-022 | ✅ same | GoProofInteropTests.ChangedProofOption_IsRejected, TamperedBody_IsRejected; audit: compared with Go
DI-023 | ✅ same | GoProofInteropTests.ChangedProofOption_IsRejected, TamperedBody_IsRejected; audit: compared with Go
DI-024 | ✅ same | GoProofInteropTests.ChangedProofOption_IsRejected, TamperedBody_IsRejected; audit: compared with Go
DI-025 | ✅ same | GoProofInteropTests.ChangedProofOption_IsRejected, TamperedBody_IsRejected; audit: compared with Go
DI-026 | ✅ same | JsonMapBehaviourTests.EcdsaRdfc_ProofValueForms; audit: compared with Go
DI-027 | ✅ same | JsonMapBehaviourTests.EcdsaRdfc_ProofValueForms (secp256k1; a P-384 VM already fails in VerificationMethodMaterial); audit: compared with Go
DI-028 | ✅ same | JsonMapBehaviourTests.EcdsaRdfc_ProofValueForms; audit: compared with Go
DI-029 | ✅ same | GoProofInteropTests legacyP256/legacySecp (a P-384 legacy key is not parsed by VerificationMethodMaterial, owned by common) Go main #236: a 65-byte value needs v in 0, 1, 27, 28 (LegacyLosslessTests.LegacyHex_RecoveryByte); audit: compared with Go
DI-030 | ✅ same | JsonMapBehaviourTests.RevokedKey_IsRejectedByEverySuite; audit: compared with Go
DI-031 | ✅ same | JsonMapBehaviourTests.Dispatch; audit: compared with Go
DI-032 | ✅ same | JsonMapBehaviourTests.Dispatch; audit: compared with Go
DI-033 | ✅ same | JsonMapBehaviourTests.Dispatch; audit: compared with Go
DI-034 | ✅ same | JsonMapBehaviourTests.Dispatch; verify34: compared with Go
DI-035 | ✅ same | GoProofInteropTests.GoSignedDocument_Verifies(proofSet), JsonMapBehaviourTests.Dispatch; audit: compared with Go
DI-036 | ✅ same | GoProofInteropTests.GoSignedDocument_Verifies(proofSet), JsonMapBehaviourTests.Dispatch; audit: compared with Go
DI-037 | ✅ same | JsonMapBehaviourTests.Dispatch; audit: compared with Go
DI-038 | ✅ same | JsonMapBehaviourTests.Dispatch; audit: compared with Go
DI-039 | ✅ same | JsonMapBehaviourTests.Dispatch; audit: compared with Go
DI-040 | ✅ same | JsonMapBehaviourTests.Dispatch; audit: compared with Go
DI-041 | ✅ same | JsonMapBehaviourTests.DidFromFieldAndSignerDid; audit: compared with Go
DI-042 | ✅ same | JsonMapBehaviourTests.DidFromFieldAndSignerDid; verify34: compared with Go
DI-043 | ✅ same | JsonMapBehaviourTests.Dispatch; verify34: compared with Go
DI-044 | ✅ same | JsonMapBehaviourTests.ExternalSigning; verify34: compared with Go
DI-045 | ✅ same | JsonMapBehaviourTests.ExternalSigning; verify34: compared with Go
DI-046 | ✅ same | JsonMapBehaviourTests.ExternalSigning; verify34: compared with Go
DI-047 | ✅ same | JsonMapBehaviourTests.ExternalSigning; verify34: compared with Go
DI-048 | ✅ same | JsonMapBehaviourTests.ExternalSigning; verify34: compared with Go
DI-049 | ✅ same | JsonMapBehaviourTests.ProofConfiguration_NeedsAContext; verify34: compared with Go
DI-050 | ✅ same | JsonMapBehaviourTests.ExternalSigning; verify34: compared with Go
DI-051 | ✅ same | JsonMapBehaviourTests.ExternalSigning; verify34: compared with Go
DI-052 | ✅ same | JsonMapBehaviourTests.ProofObject_RoundTripsEveryMember (unlike Go, keys are matched case-sensitively); audit: compared with Go
DI-053 | ✅ same | JsonMapBehaviourTests.ProofObject_RoundTripsEveryMember (unlike Go, keys are matched case-sensitively); audit: compared with Go
DI-054 | ✅ same | JsonMapBehaviourTests.ProofObject_RoundTripsEveryMember (unlike Go, keys are matched case-sensitively); audit: compared with Go
DI-055 | ✅ same | JsonMapBehaviourTests.ProofObject_RoundTripsEveryMember (unlike Go, keys are matched case-sensitively); audit: compared with Go
DI-056 | ✅ same | JsonMapBehaviourTests.ProofObject_RoundTripsEveryMember; verify34: compared with Go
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
DI-067 | ✅ same | JsonMapBehaviourTests.SuiteFollowsTheKey; verify34: compared with Go
DI-068 | ✅ same | JsonMapBehaviourTests.Secp256k1_WireFormatAndLowS; audit: compared with Go
DI-069 | ✅ same | GoProofInteropTests secp (Go-signed) and ChangedProofOption_IsRejected; audit: compared with Go
DI-070 | ✅ same | JsonMapBehaviourTests.Secp256k1_WireFormatAndLowS; verify34: compared with Go
DI-071 | ✅ same | JsonMapBehaviourTests.Secp256k1_WireFormatAndLowS; verify34: compared with Go
DI-072 | ✅ same | JsonMapBehaviourTests.Secp256k1_VerificationIsStrict; audit: compared with Go
DI-073 | ✅ same | JsonMapBehaviourTests.Secp256k1_VerificationIsStrict; audit: compared with Go
DI-074 | ✅ same | JsonMapBehaviourTests.Secp256k1_VerificationIsStrict; audit: compared with Go
DI-075 | ✅ same | JsonMapBehaviourTests.Secp256k1_VerificationIsStrict; verify34: compared with Go
DI-076 | ✅ same | JsonMapBehaviourTests.Secp256k1_VerificationIsStrict; audit: compared with Go
DI-077 | ✅ same | JsonMapBehaviourTests.Secp256k1_VerificationIsStrict; audit: compared with Go
DI-078 | ✅ same | GoProofInteropTests secp (Go-signed) and ChangedProofOption_IsRejected; audit: compared with Go
DI-079 | ✅ same | GoProofInteropTests secp (Go-signed) and ChangedProofOption_IsRejected; audit: compared with Go
DI-080 | ✅ same | JsonMapBehaviourTests.Secp256k1_VerificationIsStrict; audit: compared with Go
DI-081 | ✅ same | JsonMapBehaviourTests.Secp256k1_SigningRefusals, Signing_FailureLeavesTheDocumentUntouched; verify34: compared with Go
DI-082 | ✅ same | JsonMapBehaviourTests.Secp256k1_SigningRefusals, Signing_FailureLeavesTheDocumentUntouched; verify34: compared with Go
DI-083 | ✅ same | curve compared by order N; verify34: compared with Go
DI-084 | ✅ same | JsonMapBehaviourTests.Secp256k1_WireFormatAndLowS; audit: compared with Go
DI-085 | ✅ same | JsonMapBehaviourTests.Secp256k1_SigningRefusals, Signing_FailureLeavesTheDocumentUntouched; verify34: compared with Go
DI-086 | ✅ same | JsonMapBehaviourTests.Secp256k1_SigningRefusals, Signing_FailureLeavesTheDocumentUntouched; verify34: compared with Go
DI-087 | ✅ same | JsonMapBehaviourTests.Secp256k1_SigningRefusals, Signing_FailureLeavesTheDocumentUntouched; verify34: compared with Go
DI-088 | ✅ same | GoProofInteropTests.Secp256k1SuiteContext_MatchesGo; verify34: compared with Go
DI-089 | ✅ same | GoProofInteropTests.Secp256k1SuiteContext_MatchesGo; verify34: compared with Go
DI-090 | ✅ same | JsonMapBehaviourTests.Secp256k1_SigningRefusals, Signing_FailureLeavesTheDocumentUntouched; verify34: compared with Go
DI-091 | ✅ same | GoProofInteropTests jws* (both directions with Go) Go main #236: payload is the lossless canonicalization; Jws2020EndToEndTests (Go-signed RS256 verifies, .NET-signed verified by Go main); audit: compared with Go
DI-092 | ✅ same | GoProofInteropTests jws* (both directions with Go); verify34: compared with Go
DI-093 | ✅ same | GoProofInteropTests jws* (both directions with Go); audit: compared with Go
DI-094 | ✅ same | GoProofInteropTests jws* (both directions with Go); audit: compared with Go
DI-095 | ✅ same | GoProofInteropTests jws* (both directions with Go); audit: compared with Go
DI-096 | ✅ same | GoProofInteropTests jws* (both directions with Go); audit: compared with Go
DI-097 | ✅ same | JsonMapBehaviourTests.JsonWebSignature2020_Refusals; audit: compared with Go
DI-098 | ✅ same | JsonMapBehaviourTests.JsonWebSignature2020_Refusals; audit: compared with Go
DI-099 | ✅ same | JsonMapBehaviourTests.JsonWebSignature2020_Refusals; verify34: compared with Go
DI-100 | ✅ same | VC/VP AddProofByKey refuses an unknown key kind; SigningSuiteForKey too; verify34: compared with Go
DI-101 | ✅ same | GoProofInteropTests jwtProof65 / jwtProof64kid; audit: compared with Go
DI-102 | ✅ same | GoProofInteropTests jwtProof65 / jwtProof64kid Go main #236: the signature is decoded with strict base64url (LegacyLosslessTests.Signature_OnlyTheCanonicalSpellingVerifies); audit: compared with Go
DI-103 | ✅ same | JsonMapBehaviourTests.JwtProof2020_IsBoundToItsDocument; audit: compared with Go
DI-104 | ✅ same | GoProofInteropTests jwtProof65 / jwtProof64kid; audit: compared with Go
DI-105 | ❌ differs | deliberate: .NET binds the token to the document (JsonMapBehaviourTests.JwtProof2020_*); verify34: compared with Go
DI-106 | ✅ same | EcdsaSdTests W3C vectors; verify34: compared with Go
DI-107 | ✅ same | EcdsaSdTests.BaseProofValue_ParsesAndReserializesToTheSameBytes; verify34: compared with Go
DI-108 | ✅ same | EcdsaSdTests W3C vectors; verify34: compared with Go
DI-109 | ✅ same | EcdsaSdTests W3C vectors; verify34: compared with Go
DI-110 | ✅ same | EcdsaSdTests W3C vectors; verify34: compared with Go
DI-111 | ✅ same | EcdsaSdTests W3C vectors; verify34: compared with Go
DI-112 | ✅ same | EcdsaSdTests.RoundTrip, GoProofInteropTests sd*; audit: compared with Go
DI-113 | ✅ same | .NET base proof with no pointers verified by Go (scratch run); audit: compared with Go
DI-114 | ✅ same | EcdsaSdTests.RoundTrip, GoProofInteropTests sd*; audit: compared with Go
DI-115 | ✅ same | JsonMapBehaviourTests.EcdsaSd_Refusals; verify34: compared with Go
DI-116 | ✅ same | JsonMapBehaviourTests.Signing_FailureLeavesTheDocumentUntouched; verify34: compared with Go
DI-117 | ✅ same | JsonMapBehaviourTests.Signing_FailureLeavesTheDocumentUntouched; verify34: compared with Go
DI-118 | ✅ same | CanonicalizerGoParityTests.Library_RejectsEmptyOutput; verify34: compared with Go
DI-119 | ✅ same | GoProofInteropTests.ChangedProofOption_IsRejected; audit: compared with Go
DI-120 | ✅ same | EcdsaSdTests, GoProofInteropTests sdDerived; verify34: compared with Go
DI-121 | ✅ same | EcdsaSdTests, GoProofInteropTests sdDerived; verify34: compared with Go
DI-122 | ✅ same | EcdsaSdTests, GoProofInteropTests sdDerived; audit: compared with Go
DI-123 | ✅ same | EcdsaSdTests, GoProofInteropTests sdDerived; audit: compared with Go
DI-124 | ✅ same | JsonMapBehaviourTests.EcdsaSd_Refusals; audit: compared with Go
DI-125 | ✅ same | JsonMapBehaviourTests.EcdsaSd_Refusals; verify34: compared with Go
DI-126 | ✅ same | JsonMapBehaviourTests.EcdsaSd_Refusals; verify34: compared with Go
DI-127 | ✅ same | JsonMapBehaviourTests.EcdsaSd_Refusals, Verify34Tests.EcdsaSdProofValue_ReadsTheCborGoReads (indefinite lengths, tags, null); verify34: compared with Go
DI-128 | ✅ same | GoProofInteropTests vpWithDerived; audit: compared with Go
DI-129 | ✅ same | EcdsaSdTests, GoProofInteropTests; audit: compared with Go
DI-130 | ✅ same | EcdsaSdTests, GoProofInteropTests; audit: compared with Go
DI-131 | ✅ same | JsonMapBehaviourTests.EcdsaSd_Refusals, EcdsaSdTests.VerifyProof_DroppedMandatoryStatement_Fails; audit: compared with Go
DI-132 | ✅ same | JsonMapBehaviourTests.EcdsaSd_Refusals, EcdsaSdTests.VerifyProof_DroppedMandatoryStatement_Fails; audit: compared with Go
DI-133 | ✅ same | EcdsaSdTests, GoProofInteropTests; audit: compared with Go
DI-134 | ✅ same | EcdsaSdTests, GoProofInteropTests; audit: compared with Go
DI-135 | ✅ same | GoProofInteropTests.ChangedProofOption_IsRejected(sdBase/sdSecpBase verificationMethod); verify34: compared with Go
DI-136 | ✅ same | EcdsaSdTests, GoProofInteropTests; audit: compared with Go
DI-137 | ✅ same | EcdsaSdTests, GoProofInteropTests; audit: compared with Go
DI-138 | ✅ same | EcdsaSdTests, GoProofInteropTests; verify34: compared with Go
DI-139 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-140 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-141 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-142 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-143 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-144 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-145 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-146 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-147 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-148 | ✅ same | matches current Go main (#190), compared case by case with a go-main driver; EcdsaSdTests.CheckPointers_*; verify34: compared with Go
DI-149 | ✅ same | matches current Go main (#190), compared case by case with a go-main driver; EcdsaSdTests.Proofs_RefuseAPointerWithoutLeadingSlash; verify34: compared with Go
DI-150 | ✅ same | EcdsaSdTests.JsonPointer_SelectionRules, JsonMapBehaviourTests.JsonPointer_Selection; audit: compared with Go
DI-151 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-152 | ✅ same | matches current Go main (#190): real null array items are kept (EcdsaSdTests.SelectJsonLd_KeepsNullArrayItems); audit: compared with Go
DI-153 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-154 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-155 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; verify34: compared with Go
DI-156 | ✅ same | matches current Go main (#190), compared case by case with a go-main driver; EcdsaSdTests.PointerErrors_QuoteOnlyTheStartOfAPointer; verify34: compared with Go
DI-158 | ✅ same | JsonMapBehaviourTests.JsonPointer_Selection, EcdsaSdTests; audit: compared with Go
DI-159 | ✅ same | EcdsaSdTests.Proofs_RefuseAPointerThatDoesNotMatch; audit: compared with Go
DI-160 | ✅ same | matches current Go main (#190), compared case by case with a go-main driver; stored pointers verify and derive as v1.14.1: EcdsaSdTests.BaseProofsWithUncheckedMandatoryPointers_StillVerifyAndDerive; verify34: compared with Go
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
DI-177 | ✅ same | GoCanonTests.Strict_MatchesGo (pathological IRIs: see notes); verify34: compared with Go
DI-178 | ✅ same | GoCanonTests.Strict_MatchesGo (pathological IRIs: see notes); audit: compared with Go
DI-179 | ✅ same | GoProofInteropTests.LegacyCanonicalization_MatchesGo, CanonicalizerGoParityTests (GoJsonLdTests: 710 documents, strict, legacy and lossless forms compared with Go main); audit: compared with Go
DI-180 | ✅ same | GoProofInteropTests.LegacyCanonicalization_MatchesGo, CanonicalizerGoParityTests; audit: compared with Go; Go main #236: Hash() / CanonicalizeFull still drop it (Hash_StaysLenient); legacy hex and JsonWebSignature2020 refuse it, verify and sign (LegacyLosslessTests.LegacyHex_UndefinedTerm_IsNotVerified, Jws2020EndToEndTests.UndefinedTerm_IsNeitherSignedNorVerified)
DI-181 | ✅ same | GoProofInteropTests.LegacyCanonicalization_MatchesGo, CanonicalizerGoParityTests (GoJsonLdTests: 710 documents, strict, legacy and lossless forms compared with Go main); audit: compared with Go
DI-182 | ✅ same | GoProofInteropTests.LegacyCanonicalization_MatchesGo, CanonicalizerGoParityTests (GoJsonLdTests: 710 documents, strict, legacy and lossless forms compared with Go main); audit: compared with Go
DI-183 | ✅ same | GoCanonTests.Urdna2015Suite_MatchesGo (62 inputs); verify34: compared with Go
DI-184 | ✅ same | ProcessorBoundsTests; audit: compared with Go
DI-185 | ✅ same | ProcessorBoundsTests; audit: compared with Go
DI-186 | ✅ same | ProcessorBoundsTests; audit: compared with Go
DI-187 | ✅ same | ProcessorBoundsTests; audit: compared with Go
DI-188 | ✅ same | ProcessorBoundsTests; audit: compared with Go
DI-189 | ✅ same | ProcessorBoundsTests; audit: compared with Go
DI-190 | ✅ same | ProcessorBoundsTests; verify34: compared with Go
DI-191 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1); verify34: compared with Go
DI-192 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1); verify34: compared with Go
DI-193 | ✅ same | ProcessorBoundsTests. An unfollowed alternate with an empty host, an impossible port or a backslash is refused (Go lets it pass); verify34: compared with Go
DI-194 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1); verify34: compared with Go
DI-195 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1); verify34: compared with Go
DI-196 | ✅ same | EnvironmentProxyTests.DefaultGuardedClientsIgnoreTheEnvironmentProxy (document loader and digitalcredential clients; also checked by hand with HTTP_PROXY set). The DID resolver and status-list clients use the environment proxy, as Go's do; verify34: compared with Go
DI-197 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1); verify34: compared with Go
DI-198 | ✅ same | ProcessorBoundsTests. Only the error class differs for "http://:port" (scheme, Go: address) and a redirect to ftp (scheme, Go: load only); verify34: compared with Go
DI-199 | ✅ same | ProcessorBoundsTests. A custom client with AllowAutoRedirect follows redirects itself, outside the 16/10 counts, and decompresses only if built to; verify34: compared with Go
DI-200 | ✅ same | ProcessorBoundsTests.LoadDocument_ReadsLinkHeadersAsJsonGold; verify34: compared with Go
DI-201 | ✅ same | ProcessorBoundsTests.LoadDocument_MeasuresTheValueNotTheResponse, LoadDocument_RefusesOversizedResponse (as json-gold only the first JSON value must fit 1 MiB); verify34: compared with Go
DI-202 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1); verify34: compared with Go
DI-203 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1); verify34: compared with Go
DI-204 | ✅ same | ProcessorBoundsTests.LoadDocument_DecodesOneStrictValue; verify34: compared with Go
DI-205 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1); verify34: compared with Go
DI-206 | ✅ same | ProcessorBoundsTests (.NET also bundles citizenship/v4rc1); verify34: compared with Go
DI-207 | ✅ same | ProcessorBoundsTests.NestedRemoteContexts_FollowTheLoadLimit; verify34: compared with Go
DI-208 | ✅ same | ProcessorBoundsTests.NestedRemoteContexts_FollowTheLoadLimit; verify34: compared with Go
DI-209 | ✅ same | ProcessorBoundsTests.LoadDocument_MeasuresTheValueNotTheResponse; boundary equal at 4 MiB; verify34: compared with Go
DI-210 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go); audit: compared with Go
DI-211 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go); audit: compared with Go
DI-212 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go); verify34: compared with Go
DI-213 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go); verify34: compared with Go
DI-214 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go); audit: compared with Go
DI-215 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go); audit: compared with Go
DI-216 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go); verify34: compared with Go
DI-217 | ✅ same | ProcessorBoundsTests (the 1024-load count itself is untested, as in Go); verify34: compared with Go
DI-218 | ✅ same | GoProofInteropTests.VerifyJsonSignature_MatchesGo; audit: compared with Go
DI-219 | ✅ same | GoProofInteropTests.VerifyJsonSignature_MatchesGo; audit: compared with Go
DI-220 | ✅ same | GoProofInteropTests.VerifyJsonSignature_MatchesGo; audit: compared with Go
DI-221 | ✅ same | GoProofInteropTests.VerifyJsonSignature_MatchesGo; audit: compared with Go
DI-222 | ✅ same | GoProofInteropTests.VerifyJsonSignature_MatchesGo; audit: compared with Go
DI-223 | ✅ same | JsonMapBehaviourTests.RawVerifiers, JsonWebSignature2020_Refusals Go main #236: recovery byte of 65 bytes is 0, 1, 27 or 28 (LegacyLosslessTests.LegacyHex_RecoveryByte); audit: compared with Go
DI-224 | ✅ same | JsonMapBehaviourTests.RawVerifiers, JsonWebSignature2020_Refusals; audit: compared with Go
DI-225 | ✅ same | JsonMapBehaviourTests.RawVerifiers, JsonWebSignature2020_Refusals; verify34: compared with Go
DI-226 | ✅ same | JsonMapBehaviourTests.RawVerifiers, JsonWebSignature2020_Refusals; verify34: compared with Go
DI-227 | ✅ same | SchemaAndJcsTests; verify34: compared with Go pattern, patternProperties and format regex follow Go RE2, $schema picks the draft, date year 0000: SchemaGoDifferentialTests (747 cases from gojsonschema), Re2GoTests (1573 patterns from regexp)
DI-228 | ✅ same | SchemaAndJcsTests; verify34: compared with Go pattern, patternProperties and format regex follow Go RE2, $schema picks the draft, date year 0000: SchemaGoDifferentialTests (747 cases from gojsonschema), Re2GoTests (1573 patterns from regexp)
DI-229 | ✅ same | SchemaAndJcsTests; verify34: compared with Go pattern, patternProperties and format regex follow Go RE2, $schema picks the draft, date year 0000: SchemaGoDifferentialTests (747 cases from gojsonschema), Re2GoTests (1573 patterns from regexp)
DI-230 | ✅ same | SchemaAndJcsTests; verify34: compared with Go pattern, patternProperties and format regex follow Go RE2, $schema picks the draft, date year 0000: SchemaGoDifferentialTests (747 cases from gojsonschema), Re2GoTests (1573 patterns from regexp)
DI-231 | ✅ same | SchemaAndJcsTests.WithoutALoader_*: 57 reference forms compared with Go (all identical). SchemaReferenceGoTests: 140 cases with ids (66 spellings of one URL that match or not), pointers, drafts of the referrer, and a loader's $ref (files included), all as Go main. No message repeats a file's content; 16 MiB and 10 s limits. Strictness: WithSchemaLoader, and WithSchemaRefsPublicOnly (a $ref in the loader's schemas then reaches public http(s) only) pattern, patternProperties and format regex follow Go RE2, $schema picks the draft, date year 0000: SchemaGoDifferentialTests (747 cases from gojsonschema), Re2GoTests (1573 patterns from regexp)
DI-232 | ✅ same | SchemaAndJcsTests; verify34: compared with Go pattern, patternProperties and format regex follow Go RE2, $schema picks the draft, date year 0000: SchemaGoDifferentialTests (747 cases from gojsonschema), Re2GoTests (1573 patterns from regexp)
DI-233 | ✅ same | VcContentAndOptionTests.SchemaValidation_* (custom loader; library is JsonSchema.Net, not gojsonschema) pattern, patternProperties and format regex follow Go RE2, $schema picks the draft, date year 0000: SchemaGoDifferentialTests (747 cases from gojsonschema), Re2GoTests (1573 patterns from regexp); audit: compared with Go
DI-234 | ✅ same | VcContentAndOptionTests.SchemaValidation_* (custom loader; library is JsonSchema.Net, not gojsonschema) pattern, patternProperties and format regex follow Go RE2, $schema picks the draft, date year 0000: SchemaGoDifferentialTests (747 cases from gojsonschema), Re2GoTests (1573 patterns from regexp); audit: compared with Go
DI-235 | ✅ same | Rfc8785Tests, SchemaAndJcsTests.Jcs_Leftovers, Rfc8785GoTests (1391 inputs, outputs and error texts from json-gold's canonicalizer; hex floats, digit underscores, inf and nan as strconv.ParseFloat; keys with invalid UTF-8 sort each bad byte as U+FFFD); audit: compared with Go
DI-236 | ✅ same | Rfc8785Tests, SchemaAndJcsTests.Jcs_Leftovers, Rfc8785GoTests (1391 inputs, outputs and error texts from json-gold's canonicalizer; hex floats, digit underscores, inf and nan as strconv.ParseFloat; keys with invalid UTF-8 sort each bad byte as U+FFFD); audit: compared with Go
DI-237 | ✅ same | Rfc8785Tests, SchemaAndJcsTests.Jcs_Leftovers, Rfc8785GoTests (1391 inputs, outputs and error texts from json-gold's canonicalizer; hex floats, digit underscores, inf and nan as strconv.ParseFloat; keys with invalid UTF-8 sort each bad byte as U+FFFD); audit: compared with Go
DI-238 | ✅ same | Rfc8785Tests, SchemaAndJcsTests.Jcs_Leftovers, Rfc8785GoTests (1391 inputs, outputs and error texts from json-gold's canonicalizer; hex floats, digit underscores, inf and nan as strconv.ParseFloat; keys with invalid UTF-8 sort each bad byte as U+FFFD); audit: compared with Go
DI-239 | ✅ same | Rfc8785Tests, SchemaAndJcsTests.Jcs_Leftovers, Rfc8785GoTests (1391 inputs, outputs and error texts from json-gold's canonicalizer; hex floats, digit underscores, inf and nan as strconv.ParseFloat; keys with invalid UTF-8 sort each bad byte as U+FFFD); audit: compared with Go
DI-240 | ✅ same | Rfc8785Tests, SchemaAndJcsTests.Jcs_Leftovers, Rfc8785GoTests (1391 inputs, outputs and error texts from json-gold's canonicalizer; hex floats, digit underscores, inf and nan as strconv.ParseFloat; keys with invalid UTF-8 sort each bad byte as U+FFFD); audit: compared with Go
DI-241 | ✅ same | Rfc8785Tests, SchemaAndJcsTests.Jcs_Leftovers, Rfc8785GoTests (1391 inputs, outputs and error texts from json-gold's canonicalizer; hex floats, digit underscores, inf and nan as strconv.ParseFloat; keys with invalid UTF-8 sort each bad byte as U+FFFD); audit: compared with Go
DI-242 | ✅ same | run with Go's examples/interop/verify.mjs and digitalbazaar/vc: Go- and .NET-issued credentials verify, a changed claim does not; verify34: compared with Go
DI-243 | ✅ same | w3c/vc-di-ecdsa-test-suite run against both servers: same totals (rdfc 41 passed 1 pending, sd 47 passed 1 pending); same status codes on bad requests. /verify checks proofs only, as Go's; verify34: compared with Go
DI-245 | ✅ same | CredentialRegistry.VerifyVcHashByTxAsync / VerifyVcHashOnChainAsync against a local RPC stub: same verdicts as Go; verify34: compared with Go

Totals: 281 IDs; ✅ same 278, N/A 1, ❌ differs 2. Compared with Go: 279 (the audit and verify34).

## Notes: differences that have no case ID

JSON-LD expansion, context processing and compaction are a port of json-gold v0.7.0 (Processor/JsonLd*.cs);
dotNetRDF is gone and credentials/v2 is Go's file again. What still differs, all found by fuzzing both sides:

- Strict canonicalization refuses what Go leaves out of the signed bytes: a property under a blank node label, an
  IRI json-gold drops, and any error inside the value of @set / @list (json-gold swallows it). Upstream bypass.
- An @json value that is an array, null or a non-JSON string: strict canonicalization refuses it (Go signs a fixed
  error text instead of the value, so it protects nothing; upstream bug). The lenient form (Hash(), legacy proofs)
  writes json-gold's literal "JSON Canonicalization error ..." as Go does, so Go's anchored digests reproduce
  (JsonLiteralGoTests, 90 values compared with Go main).
- Every @base resolves as in Go: Iri.cs and GoUrl.cs port json-gold's Resolve and RemoveBase over Go 1.26's net/url
  (Parse, ResolveReference, String), so a `urn:`, a non-ASCII or a malformed base gives Go's IRIs, and compaction makes
  IRIs relative to @base (GoBaseTests: 1300 IRI inputs and 260 documents compared with Go main, 250000 more
  in the fuzzing). Where Go panics on a nil URL there is an error. A host with several colons is read as a Go module
  below 1.26 does (GODEBUG urlstrictcolons=0), as the Go SDK's own go.mod does.
- A number of 2^63 gives xsd:double, as Go on amd64 (Go on arm64 gives xsd:integer). -0.0 typed xsd:double
  loses its sign in the strict path.
- ecdsa-sd-2023 keeps json-gold's N-Quads unescape bug for byte parity: a literal containing a backslash escape
  sequence gives a derived proof that neither Go nor .NET can verify.
- Go is not deterministic for interchangeable blank nodes (it can reject its own ecdsa-sd proof); .NET is.
- Nested remote contexts follow Go's 1024-load limit; a thread whose stack cannot hold them gets ContextOverflowException.
- credentialSchema: formats follow gojsonschema; email is Go net/mail ParseAddress (NetMail.cs; comments, groups and RFC 2047 words included; SchemaEmailGoTests, 1028 strings), numbers are
  held exactly as Go's big.Rat does (Schema/SchemaNumbers.cs): JsonSchema.Net reads them into System.Decimal, so when a
  number of the credential or of a schema is not one a decimal holds as Go reads it (1e30, 5e-324, a 30-digit integer,
  -0, 0.1000000000000000055511151231257827), the run starts again with every number of the credential replaced by an id
  (its float64, as Go compares an enum, const or unique entry) and minimum, maximum, the exclusive bounds, multipleOf
  and type integer answered here for those numbers (SchemaReferenceGoTests, go-schema-number-cases.json: 33 schemas
  against 1134 numbers, go-schema-number-fuzz.json: 500 random schemas against 34 numbers, and every other schema case
  run in this mode too). A length or count (minLength, maxItems ...)
  is taken only as digits that fit an int64, as in Go (1e2 and 5.0 are refused). Go's regexps (RE2) are run here
  (Schema/Re2.cs, not .NET regex): a pattern is evaluated against the instance's strings and handed to the
  library as an alternation of the matches. \b and \B are ASCII-only as in Go and stay linear: for a pattern that has
  them every character from U+0080 on is replaced by a placeholder before matching (see the Re2 type comment), so
  NonBacktracking's own \b sees ASCII word characters only. Gaps: a pattern whose automaton .NET estimates above Go's
  own size limit is refused (for a \b pattern also one with more than 8448 stretches between class boundaries);
  NonBacktracking's size threshold is raised for the process (AppContext REGEX_NONBACKTRACKING_MAX_AUTOMATA_SIZE)
  unless the host set it. Unicode tables are Go's 15.0.0 on every runtime: categories, scripts and case folding are
  all embedded (Re2Unicode.cs, Re2Scripts.cs), none from the runtime, so code points added in Unicode 15.1 and 16 are
  unassigned (\p{Cn}) as in Go (Re2UnicodeBoundaryTests). Duplicate `enum` entries are found as gojsonschema does
  (marshalWithoutNumber: numbers as float64, so 1 and 1.0 are one entry and 0 and -0 are not; object keys sorted) and
  the schema is refused, as is a number beyond float64.
