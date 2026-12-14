# 05 jose parity (Credential/Jose, Tests/Credential/Jose)

"differential vs Go" means an independent audit fed Go v1.14.1 and this SDK the same input and saw the same
decision, bytes and error class. The JO-A rows are API names, proven only through the cases below.

JO-A01 | ✅ same | JoseJson.EncodeSegment/DecodeSegment
JO-A02 | ✅ same | JoseJson.Decode/DecodeObject/MaxDepth
JO-A03 | ✅ same | JoseJson.DecodeStringMember
JO-A04 | ✅ same | JoseJson.Encode
JO-A05 | ✅ same | JoseException + JoseError
JO-A06 | ✅ same | Jws.SignAsync
JO-A07 | ✅ same | Jws.Verify
JO-A08 | ✅ same | Jws.UnverifiedHeader/UnverifiedPayload
JO-A09 | ✅ same | JwsHeader
JO-A10 | ✅ same | IJwsSigner
JO-A11 | ✅ same | JwsSigner.PrivateKey
JO-A12 | ✅ same | JwsSigner.Digest
JO-A13 | ✅ same | Jws.ES256/ES256K
JO-A14 | ✅ same | JoseError (jws group)
JO-A15 | ✅ same | Jwt.NumericDate/DateClaim
JO-A16 | ✅ same | Jwt.CheckExpNbf
JO-A17 | ✅ same | Jwt.CheckAud
JO-A18 | ✅ same | Jwk.ToPublicKey/FromPublicKey
JO-A19 | ✅ same | SelectiveDisclosure.Split
JO-A20 | ✅ same | SelectiveDisclosure.ParseDisclosure, Disclosure
JO-A21 | ✅ same | SelectiveDisclosure.Conceal, ConcealOptions
JO-A22 | ✅ same | IReadOnlyList<object?> path, SelectiveDisclosure.FormatPath (Go Path.String output, GoJoseCaseTests.PathString)
JO-A23 | ✅ same | SelectiveDisclosure.Recreate (takes the encoded strings, Go the parsed disclosures), Recreated.Claims
JO-A24 | ✅ same | Recreated.Disclosures
JO-A25 | ✅ same | Recreated.Disclosed
JO-A26 | ✅ same | Recreated.Issued, ClaimNode
JO-A27 | ✅ same | KeyBinding.SdHash
JO-A28 | ✅ same | KeyBinding.CreateAsync, KbClaims
JO-A29 | ✅ same | KeyBinding.Verify, KbVerifyParams
JO-A30 | ✅ same | JoseError.Kb*
JO-001 | ✅ same | differential vs Go; JsonTests.SegmentRoundTrip
JO-002 | ✅ same | differential vs Go; JsonTests.SegmentRejects; GoVectorTests.SameDecisionsAndResultsAsGo(segment)
JO-003 | ✅ same | differential vs Go; JsonTests.SegmentRejects; GoVectorTests.SameDecisionsAndResultsAsGo(segment)
JO-004 | ✅ same | differential vs Go; JsonTests.SegmentRejects; GoVectorTests.SameDecisionsAndResultsAsGo(segment)
JO-005 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(json)
JO-006 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(json)
JO-007 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(json)
JO-008 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(json)
JO-009 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(json)
JO-010 | ✅ same | differential vs Go; JsonTests.DecodeNumbersArraysDepth
JO-011 | ✅ same | differential vs Go; JsonTests.ObjectRejectsNonObject
JO-012 | ✅ same | differential vs Go; JsonTests.DecodeNumbersArraysDepth; GoVectorTests.SameDecisionsAndResultsAsGo(json)
JO-013 | ✅ same | differential vs Go; JsonTests.DecodeNumbersArraysDepth; GoVectorTests.SameDecisionsAndResultsAsGo(json)
JO-014 | ✅ same | differential vs Go; JsonTests.DecodeNumbersArraysDepth; GoVectorTests.SameDecisionsAndResultsAsGo(json)
JO-015 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(member)
JO-016 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(member)
JO-017 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(member)
JO-018 | ✅ same | differential vs Go; JsonTests.StringMemberBuildsNothingElse
JO-019 | ✅ same | differential vs Go; JsonTests.StringMemberBuildsNothingElse
JO-020 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(member)
JO-021 | ✅ same | differential vs Go; JsonTests.StringMemberDepth; GoVectorTests.SameDecisionsAndResultsAsGo(member)
JO-022 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(member)
JO-023 | ✅ same | differential vs Go; JsonTests.LoneSurrogateKeyComparesAsReplacementCharacter
JO-024 | ✅ same | differential vs Go; JsonTests.EncodeMatchesGoBytes (bytes from Go)
JO-025 | ✅ same | differential vs Go; JsonTests.EncodeMatchesGoBytes (bytes from Go)
JO-026 | ✅ same | differential vs Go; JsonTests.EncodeRejectsUnencodable
JO-027 | ✅ same | differential vs Go; the same raw bytes as JsonElement and JsonNode: same decision and output (JsonNode used to escape non-ASCII, accept bad UTF-8 and crash on an escaped lone surrogate: fixed); GoJoseCaseTests.RawFragments
JO-028 | ✅ same | differential vs Go; JwsTests.RoundTrip; JwsTests.GoTokenVerifiesAndEs256kBytesMatch
JO-029 | ✅ same | differential vs Go; JwsTests.RoundTrip; JwsTests.GoTokenVerifiesAndEs256kBytesMatch
JO-030 | ✅ same | differential vs Go; JwsTests.RoundTrip; JwsTests.GoTokenVerifiesAndEs256kBytesMatch
JO-031 | ✅ same | differential vs Go; JwsTests.HeaderAlgMustMatch
JO-032 | ✅ same | differential vs Go; JwsTests.HeaderAlgMustMatch
JO-033 | ✅ same | differential vs Go; JwsTests.SignRejectsBeforeSigning; a BouncyCastle key cannot lack a coordinate
JO-034 | ✅ same | differential vs Go; JwsTests.SignRejectsBeforeSigning
JO-035 | ✅ same | differential vs Go; JwsTests.SignRejectsBeforeSigning
JO-036 | ✅ same | differential vs Go; JwsTests.SignRejectsBeforeSigning
JO-037 | ✅ same | differential vs Go; JwsTests.HeaderIsNotHtmlEscaped
JO-038 | ✅ same | differential vs Go; JwsTests.SignRejectsBeforeSigning
JO-039 | ✅ same | differential vs Go; JwsTests.SignRejectsBeforeSigning
JO-040 | ✅ same | differential vs Go; JwsTests.SignRejectsBeforeSigning; .NET has no nil context
JO-041 | ✅ same | differential vs Go; JwsTests.SelfCheck
JO-042 | ✅ same | differential vs Go; JwsTests.SelfCheck
JO-043 | ✅ same | differential vs Go; JwsTests.HighSIsKept
JO-044 | ✅ same | differential vs Go; JwsTests.SignerFailure
JO-045 | ✅ same | differential vs Go; cancelled before or inside the signer, which gives up or goes on; GoJoseCaseTests.CancellationAndHeader
JO-046 | ✅ same | differential vs Go; accepted and refused headers left untouched on both sides; GoJoseCaseTests.CancellationAndHeader, RefusedHeaderIsUntouched
JO-047 | ✅ same | differential vs Go; JwsTests.DigestSigner
JO-048 | ✅ same | differential vs Go; JwsTests.DigestSigner
JO-049 | ✅ same | differential vs Go; JwsTests.RoundTrip
JO-050 | ✅ same | differential vs Go; JwsTests.PrivateKeySignerRejects
JO-051 | ✅ same | differential vs Go; JwsTests.PrivateKeySignerRejects; a mismatched public half cannot be expressed (BouncyCastle private key has none)
JO-052 | ✅ same | differential vs Go; JwsTests.GoTokenVerifiesAndEs256kBytesMatch (ES256K token byte-equal to Go)
JO-053 | ✅ same | differential vs Go; JwsTests.VerifyMalformed; GoVectorTests.SameDecisionsAndResultsAsGo(header)
JO-054 | ✅ same | differential vs Go; JwsTests.VerifyMalformed; GoVectorTests.SameDecisionsAndResultsAsGo(header)
JO-055 | ✅ same | differential vs Go; JwsTests.VerifyMalformed; GoVectorTests.SameDecisionsAndResultsAsGo(header)
JO-056 | ✅ same | differential vs Go; JwsTests.VerifyRules
JO-057 | ✅ same | differential vs Go; JwsTests.VerifyRules
JO-058 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(header)
JO-059 | ✅ same | differential vs Go; JwsTests.VerifyRules
JO-060 | ✅ same | differential vs Go; JwsTests.VerifyRules
JO-061 | ✅ same | differential vs Go; JwsTests.VerifyRules
JO-062 | ✅ same | differential vs Go; JwsTests.RoundTrip
JO-063 | ✅ same | differential vs Go; JwsTests.VerifyRules
JO-064 | ✅ same | differential vs Go; JwsTests.VerifySignatureChecks
JO-065 | ✅ same | differential vs Go; JwsTests.VerifySignatureChecks
JO-066 | ✅ same | differential vs Go; JwsTests.VerifySignatureChecks
JO-067 | ✅ same | differential vs Go; Go-built key and signatures s=1, n+1, n-1, 0; GoJoseCaseTests.ScalarsAreNotReducedModN
JO-068 | ✅ same | differential vs Go; Go-built key and signatures r=1, n+1; GoJoseCaseTests.ScalarsAreNotReducedModN
JO-069 | ✅ same | differential vs Go; JwsTests.Rfc7515AppendixA3
JO-070 | ✅ same | differential vs Go; JwsTests.VerifySignatureChecks
JO-071 | ✅ same | differential vs Go; JwsTests.VerifySignatureChecks
JO-072 | ✅ same | differential vs Go; JwsTests.SignRejectsBeforeSigning
JO-073 | ✅ same | differential vs Go; JwsTests.SignRejectsBeforeSigning
JO-074 | ✅ same | differential vs Go; JwsTests.UnverifiedReads
JO-075 | ✅ same | differential vs Go; JwsTests.TypIs
JO-076 | ✅ same | differential vs Go; JwsTests.TypIs
JO-077 | ✅ same | differential vs Go; JwsTests.TypIs
JO-078 | ✅ same | differential vs Go; JwtJwkTests.NumericDates; GoVectorTests.SameDecisionsAndResultsAsGo(date)
JO-079 | ✅ same | differential vs Go; JwtJwkTests.NumericDates; GoVectorTests.SameDecisionsAndResultsAsGo(date)
JO-080 | ✅ same | differential vs Go; JwtJwkTests.NumericDates; GoVectorTests.SameDecisionsAndResultsAsGo(date); Go range kept, dates outside .NET range clamp to MinValue/MaxValue
JO-081 | ✅ same | differential vs Go; JwtJwkTests.NumericDates; GoVectorTests.SameDecisionsAndResultsAsGo(date)
JO-082 | ✅ same | differential vs Go; JwtJwkTests.NumericDates; GoVectorTests.SameDecisionsAndResultsAsGo(date)
JO-083 | ✅ same | differential vs Go; JwtJwkTests.ExpNbf
JO-084 | ✅ same | differential vs Go; JwtJwkTests.ExpNbf
JO-085 | ✅ same | differential vs Go; JwtJwkTests.ExpNbf
JO-086 | ✅ same | differential vs Go; JwtJwkTests.ExpNbf
JO-087 | ✅ same | differential vs Go; JwtJwkTests.ExpNbf
JO-088 | ✅ same | differential vs Go; JwtJwkTests.Aud
JO-089 | ✅ same | differential vs Go; JwtJwkTests.Aud
JO-090 | ✅ same | differential vs Go; JwtJwkTests.Aud
JO-091 | ✅ same | differential vs Go; JwtJwkTests.Aud
JO-092 | ✅ same | differential vs Go; JwtJwkTests.Aud
JO-093 | ✅ same | differential vs Go; JwtJwkTests.Aud
JO-094 | ✅ same | differential vs Go; JwtJwkTests.JwkRoundTrip
JO-095 | ✅ same | differential vs Go; hand-built secp256k1 curve on both sides: same JWK and the same RFC 6979 token bytes; another order is refused; GoJoseCaseTests.ForeignCurveSigner
JO-096 | ✅ same | differential vs Go; JwtJwkTests.JwkLeadingZeroAndBadKeys; GoVectorTests.SameDecisionsAndResultsAsGo(jwk)
JO-097 | ✅ same | differential vs Go; JwtJwkTests.JwkLeadingZeroAndBadKeys; GoVectorTests.SameDecisionsAndResultsAsGo(jwk)
JO-098 | ✅ same | differential vs Go; JwtJwkTests.JwkLeadingZeroAndBadKeys; GoVectorTests.SameDecisionsAndResultsAsGo(jwk)
JO-099 | ✅ same | differential vs Go; JwtJwkTests.JwkLeadingZeroAndBadKeys; GoVectorTests.SameDecisionsAndResultsAsGo(jwk)
JO-100 | ✅ same | differential vs Go; JwtJwkTests.JwkLeadingZeroAndBadKeys; GoVectorTests.SameDecisionsAndResultsAsGo(jwk)
JO-101 | ✅ same | differential vs Go; JwtJwkTests.JwkLeadingZeroAndBadKeys; GoVectorTests.SameDecisionsAndResultsAsGo(jwk)
JO-102 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(jwk)
JO-103 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(jwk)
JO-104 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(jwk)
JO-105 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(jwk)
JO-106 | ✅ same | differential vs Go; SdJwtTests.SplitLimits
JO-107 | ✅ same | differential vs Go; SdJwtTests.SplitLimits
JO-108 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(split)
JO-109 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(split)
JO-110 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(split)
JO-111 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(split)
JO-112 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(split)
JO-113 | ✅ same | differential vs Go; SdJwtTests.RfcExamples
JO-114 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(parse)
JO-115 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(parse)
JO-116 | ✅ same | differential vs Go; SdJwtTests.RfcExamples
JO-117 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(recreate)
JO-118 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(recreate)
JO-119 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(recreate)
JO-120 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(recreate)
JO-121 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(recreate)
JO-122 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(recreate)
JO-123 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(recreate)
JO-124 | ✅ same | differential vs Go; SdJwtTests.SplitLimits
JO-125 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(recreate)
JO-126 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(recreate)
JO-127 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(recreate)
JO-128 | ✅ same | differential vs Go; GoVectorTests.SameDecisionsAndResultsAsGo(recreate)
JO-129 | ✅ same | differential vs Go; SdJwtTests.UnreferencedAreNotParsedAndEmptyObjectStays
JO-130 | ✅ same | differential vs Go; SdJwtTests.RfcExamples
JO-131 | ✅ same | differential vs Go; SdJwtTests.PathQueriesAndIssuedTree
JO-132 | ✅ same | differential vs Go; SdJwtTests.PathQueriesAndIssuedTree
JO-133 | ✅ same | differential vs Go; SdJwtTests.PathQueriesAndIssuedTree
JO-134 | ✅ same | differential vs Go; SdJwtTests.PathQueriesAndIssuedTree
JO-135 | ✅ same | differential vs Go; SdJwtTests.ConcealRoundTrip
JO-136 | ✅ same | differential vs Go; SdJwtTests.ConcealRoundTrip
JO-137 | ✅ same | differential vs Go; SdJwtTests.ConcealRejects
JO-138 | ✅ same | differential vs Go; SdJwtTests.ConcealRejects
JO-139 | ✅ same | differential vs Go; SdJwtTests.ConcealRejects
JO-140 | ✅ same | differential vs Go; SdJwtTests.ConcealRejects
JO-141 | ✅ same | differential vs Go; SdJwtTests.ConcealRejects
JO-142 | ✅ same | differential vs Go; SdJwtTests.ConcealRejects
JO-143 | ✅ same | differential vs Go; SdJwtTests.ConcealRoundTrip
JO-144 | ✅ same | differential vs Go; both fed the same random stream: payload and disclosures byte for byte; GoConcealRandomTests.SameRandomnessSameBytes
JO-145 | ✅ same | differential vs Go; SdJwtTests.ConcealRoundTrip
JO-146 | ✅ same | differential vs Go; SdJwtTests.RfcKeyBinding
JO-147 | ✅ same | differential vs Go; SdJwtTests.KbRoundTrip; SdJwtTests.GoSdJwtVerifies
JO-148 | ✅ same | differential vs Go; SdJwtTests.KbCreateRejects
JO-149 | ✅ same | differential vs Go; SdJwtTests.KbCreateRejects
JO-150 | ✅ same | differential vs Go; SdJwtTests.KbRejects
JO-151 | ✅ same | differential vs Go; SdJwtTests.KbRejects
JO-152 | ✅ same | differential vs Go; SdJwtTests.KbRejects
JO-153 | ✅ same | differential vs Go; SdJwtTests.KbRejects
JO-154 | ✅ same | differential vs Go; SdJwtTests.KbRejects
JO-155 | ✅ same | differential vs Go; SdJwtTests.KbRejects
JO-156 | ✅ same | differential vs Go; SdJwtTests.KbRejects
JO-157 | ✅ same | differential vs Go; SdJwtTests.KbRejects
JO-158 | ✅ same | differential vs Go; SdJwtTests.KbRejects
JO-159 | ✅ same | differential vs Go; SdJwtTests.KbCallerFaults
JO-160 | ✅ same | differential vs Go; SdJwtTests.KbCallerFaults
JO-161 | ✅ same | differential vs Go; SdJwtTests.KbCallerFaults
JO-162 | ✅ same | differential vs Go; JsonTests.ErrorTextQuotesAndCuts

Go main after v1.14.1 (efc0bc9): jose changed in two texts only (git diff v1.14.1 origin/main -- jose); the reference has no IDs for them.

JO-M01 | ✅ same | Go 14e0fa1: EncodeJSON (non-UTF-8 from a Marshaler) and the secp256k1 JWK alg, use and key_ops errors no longer cite RFC 8259 or RFC 8812/7517; the .NET texts never did (JsonTests.ErrorTextQuotesAndCuts, JwtJwkTests). No behaviour changed.
