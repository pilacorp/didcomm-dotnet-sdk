# 05 jose parity (Credential/Jose, Tests/Credential/Jose)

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
JO-A22 | ✅ same | IReadOnlyList<object?> path, SelectiveDisclosure.FormatPath
JO-A23 | ✅ same | SelectiveDisclosure.Recreate, Recreated.Claims
JO-A24 | ✅ same | Recreated.Disclosures
JO-A25 | ✅ same | Recreated.Disclosed
JO-A26 | ✅ same | Recreated.Issued, ClaimNode
JO-A27 | ✅ same | KeyBinding.SdHash
JO-A28 | ✅ same | KeyBinding.CreateAsync, KbClaims
JO-A29 | ✅ same | KeyBinding.Verify, KbVerifyParams
JO-A30 | ✅ same | JoseError.Kb*
JO-001 | ✅ same | JsonTests.SegmentRoundTrip
JO-002 | ✅ same | JsonTests.SegmentRejects; GoVectorTests.SameDecisionsAndResultsAsGo(segment)
JO-003 | ✅ same | JsonTests.SegmentRejects; GoVectorTests.SameDecisionsAndResultsAsGo(segment)
JO-004 | ✅ same | JsonTests.SegmentRejects; GoVectorTests.SameDecisionsAndResultsAsGo(segment)
JO-005 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(json)
JO-006 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(json)
JO-007 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(json)
JO-008 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(json)
JO-009 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(json)
JO-010 | ✅ same | JsonTests.DecodeNumbersArraysDepth
JO-011 | ✅ same | JsonTests.ObjectRejectsNonObject
JO-012 | ✅ same | JsonTests.DecodeNumbersArraysDepth; GoVectorTests.SameDecisionsAndResultsAsGo(json)
JO-013 | ✅ same | JsonTests.DecodeNumbersArraysDepth; GoVectorTests.SameDecisionsAndResultsAsGo(json)
JO-014 | ✅ same | JsonTests.DecodeNumbersArraysDepth; GoVectorTests.SameDecisionsAndResultsAsGo(json)
JO-015 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(member)
JO-016 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(member)
JO-017 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(member)
JO-018 | ✅ same | JsonTests.StringMemberBuildsNothingElse
JO-019 | ✅ same | JsonTests.StringMemberBuildsNothingElse
JO-020 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(member)
JO-021 | ✅ same | JsonTests.StringMemberDepth; GoVectorTests.SameDecisionsAndResultsAsGo(member)
JO-022 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(member)
JO-023 | ✅ same | JsonTests.LoneSurrogateKeyComparesAsReplacementCharacter
JO-024 | ✅ same | JsonTests.EncodeMatchesGoBytes (bytes from Go)
JO-025 | ✅ same | JsonTests.EncodeMatchesGoBytes (bytes from Go)
JO-026 | ✅ same | JsonTests.EncodeRejectsUnencodable
JO-027 | ✅ same | JsonTests.EncodeRawJson (raw fragment = JsonElement/JsonNode)
JO-028 | ✅ same | JwsTests.RoundTrip; JwsTests.GoTokenVerifiesAndEs256kBytesMatch
JO-029 | ✅ same | JwsTests.RoundTrip; JwsTests.GoTokenVerifiesAndEs256kBytesMatch
JO-030 | ✅ same | JwsTests.RoundTrip; JwsTests.GoTokenVerifiesAndEs256kBytesMatch
JO-031 | ✅ same | JwsTests.HeaderAlgMustMatch
JO-032 | ✅ same | JwsTests.HeaderAlgMustMatch
JO-033 | ✅ same | JwsTests.SignRejectsBeforeSigning; a BouncyCastle key cannot lack a coordinate
JO-034 | ✅ same | JwsTests.SignRejectsBeforeSigning
JO-035 | ✅ same | JwsTests.SignRejectsBeforeSigning
JO-036 | ✅ same | JwsTests.SignRejectsBeforeSigning
JO-037 | ✅ same | JwsTests.HeaderIsNotHtmlEscaped
JO-038 | ✅ same | JwsTests.SignRejectsBeforeSigning
JO-039 | ✅ same | JwsTests.SignRejectsBeforeSigning
JO-040 | ✅ same | JwsTests.SignRejectsBeforeSigning; .NET has no nil context
JO-041 | ✅ same | JwsTests.SelfCheck
JO-042 | ✅ same | JwsTests.SelfCheck
JO-043 | ✅ same | JwsTests.HighSIsKept
JO-044 | ✅ same | JwsTests.SignerFailure
JO-045 | ✅ same | JwsTests.SignerFailure
JO-046 | ✅ same | JwsTests.HeaderAlgMustMatch
JO-047 | ✅ same | JwsTests.DigestSigner
JO-048 | ✅ same | JwsTests.DigestSigner
JO-049 | ✅ same | JwsTests.RoundTrip
JO-050 | ✅ same | JwsTests.PrivateKeySignerRejects
JO-051 | ✅ same | JwsTests.PrivateKeySignerRejects; a mismatched public half cannot be expressed (BouncyCastle private key has none)
JO-052 | ✅ same | JwsTests.GoTokenVerifiesAndEs256kBytesMatch (ES256K token byte-equal to Go)
JO-053 | ✅ same | JwsTests.VerifyMalformed; GoVectorTests.SameDecisionsAndResultsAsGo(header)
JO-054 | ✅ same | JwsTests.VerifyMalformed; GoVectorTests.SameDecisionsAndResultsAsGo(header)
JO-055 | ✅ same | JwsTests.VerifyMalformed; GoVectorTests.SameDecisionsAndResultsAsGo(header)
JO-056 | ✅ same | JwsTests.VerifyRules
JO-057 | ✅ same | JwsTests.VerifyRules
JO-058 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(header)
JO-059 | ✅ same | JwsTests.VerifyRules
JO-060 | ✅ same | JwsTests.VerifyRules
JO-061 | ✅ same | JwsTests.VerifyRules
JO-062 | ✅ same | JwsTests.RoundTrip
JO-063 | ✅ same | JwsTests.VerifyRules
JO-064 | ✅ same | JwsTests.VerifySignatureChecks
JO-065 | ✅ same | JwsTests.VerifySignatureChecks
JO-066 | ✅ same | JwsTests.VerifySignatureChecks
JO-067 | ✅ same | JwsTests.Secp256k1DoesNotReduceModN
JO-068 | ✅ same | JwsTests.Secp256k1DoesNotReduceModN
JO-069 | ✅ same | JwsTests.Rfc7515AppendixA3
JO-070 | ✅ same | JwsTests.VerifySignatureChecks
JO-071 | ✅ same | JwsTests.VerifySignatureChecks
JO-072 | ✅ same | JwsTests.SignRejectsBeforeSigning
JO-073 | ✅ same | JwsTests.SignRejectsBeforeSigning
JO-074 | ✅ same | JwsTests.UnverifiedReads
JO-075 | ✅ same | JwsTests.TypIs
JO-076 | ✅ same | JwsTests.TypIs
JO-077 | ✅ same | JwsTests.TypIs
JO-078 | ✅ same | JwtJwkTests.NumericDates; GoVectorTests.SameDecisionsAndResultsAsGo(date)
JO-079 | ✅ same | JwtJwkTests.NumericDates; GoVectorTests.SameDecisionsAndResultsAsGo(date)
JO-080 | ✅ same | JwtJwkTests.NumericDates; GoVectorTests.SameDecisionsAndResultsAsGo(date); Go range kept, dates outside .NET range clamp to MinValue/MaxValue
JO-081 | ✅ same | JwtJwkTests.NumericDates; GoVectorTests.SameDecisionsAndResultsAsGo(date)
JO-082 | ✅ same | JwtJwkTests.NumericDates; GoVectorTests.SameDecisionsAndResultsAsGo(date)
JO-083 | ✅ same | JwtJwkTests.ExpNbf
JO-084 | ✅ same | JwtJwkTests.ExpNbf
JO-085 | ✅ same | JwtJwkTests.ExpNbf
JO-086 | ✅ same | JwtJwkTests.ExpNbf
JO-087 | ✅ same | JwtJwkTests.ExpNbf
JO-088 | ✅ same | JwtJwkTests.Aud
JO-089 | ✅ same | JwtJwkTests.Aud
JO-090 | ✅ same | JwtJwkTests.Aud
JO-091 | ✅ same | JwtJwkTests.Aud
JO-092 | ✅ same | JwtJwkTests.Aud
JO-093 | ✅ same | JwtJwkTests.Aud
JO-094 | ✅ same | JwtJwkTests.JwkRoundTrip
JO-095 | ✅ same | JwtJwkTests.ForeignSecp256k1Implementation
JO-096 | ✅ same | JwtJwkTests.JwkLeadingZeroAndBadKeys; GoVectorTests.SameDecisionsAndResultsAsGo(jwk)
JO-097 | ✅ same | JwtJwkTests.JwkLeadingZeroAndBadKeys; GoVectorTests.SameDecisionsAndResultsAsGo(jwk)
JO-098 | ✅ same | JwtJwkTests.JwkLeadingZeroAndBadKeys; GoVectorTests.SameDecisionsAndResultsAsGo(jwk)
JO-099 | ✅ same | JwtJwkTests.JwkLeadingZeroAndBadKeys; GoVectorTests.SameDecisionsAndResultsAsGo(jwk)
JO-100 | ✅ same | JwtJwkTests.JwkLeadingZeroAndBadKeys; GoVectorTests.SameDecisionsAndResultsAsGo(jwk)
JO-101 | ✅ same | JwtJwkTests.JwkLeadingZeroAndBadKeys; GoVectorTests.SameDecisionsAndResultsAsGo(jwk)
JO-102 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(jwk)
JO-103 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(jwk)
JO-104 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(jwk)
JO-105 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(jwk)
JO-106 | ✅ same | SdJwtTests.SplitLimits
JO-107 | ✅ same | SdJwtTests.SplitLimits
JO-108 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(split)
JO-109 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(split)
JO-110 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(split)
JO-111 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(split)
JO-112 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(split)
JO-113 | ✅ same | SdJwtTests.RfcExamples
JO-114 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(parse)
JO-115 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(parse)
JO-116 | ✅ same | SdJwtTests.RfcExamples
JO-117 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(recreate)
JO-118 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(recreate)
JO-119 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(recreate)
JO-120 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(recreate)
JO-121 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(recreate)
JO-122 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(recreate)
JO-123 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(recreate)
JO-124 | ✅ same | SdJwtTests.SplitLimits
JO-125 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(recreate)
JO-126 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(recreate)
JO-127 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(recreate)
JO-128 | ✅ same | GoVectorTests.SameDecisionsAndResultsAsGo(recreate)
JO-129 | ✅ same | SdJwtTests.UnreferencedAreNotParsedAndEmptyObjectStays
JO-130 | ✅ same | SdJwtTests.RfcExamples
JO-131 | ✅ same | SdJwtTests.PathQueriesAndIssuedTree
JO-132 | ✅ same | SdJwtTests.PathQueriesAndIssuedTree
JO-133 | ✅ same | SdJwtTests.PathQueriesAndIssuedTree
JO-134 | ✅ same | SdJwtTests.PathQueriesAndIssuedTree
JO-135 | ✅ same | SdJwtTests.ConcealRoundTrip
JO-136 | ✅ same | SdJwtTests.ConcealRoundTrip
JO-137 | ✅ same | SdJwtTests.ConcealRejects
JO-138 | ✅ same | SdJwtTests.ConcealRejects
JO-139 | ✅ same | SdJwtTests.ConcealRejects
JO-140 | ✅ same | SdJwtTests.ConcealRejects
JO-141 | ✅ same | SdJwtTests.ConcealRejects
JO-142 | ✅ same | SdJwtTests.ConcealRejects
JO-143 | ✅ same | SdJwtTests.ConcealRoundTrip
JO-144 | ✅ same | SdJwtTests.ConcealRoundTrip
JO-145 | ✅ same | SdJwtTests.ConcealRoundTrip
JO-146 | ✅ same | SdJwtTests.RfcKeyBinding
JO-147 | ✅ same | SdJwtTests.KbRoundTrip; SdJwtTests.GoSdJwtVerifies
JO-148 | ✅ same | SdJwtTests.KbCreateRejects
JO-149 | ✅ same | SdJwtTests.KbCreateRejects
JO-150 | ✅ same | SdJwtTests.KbRejects
JO-151 | ✅ same | SdJwtTests.KbRejects
JO-152 | ✅ same | SdJwtTests.KbRejects
JO-153 | ✅ same | SdJwtTests.KbRejects
JO-154 | ✅ same | SdJwtTests.KbRejects
JO-155 | ✅ same | SdJwtTests.KbRejects
JO-156 | ✅ same | SdJwtTests.KbRejects
JO-157 | ✅ same | SdJwtTests.KbRejects
JO-158 | ✅ same | SdJwtTests.KbRejects
JO-159 | ✅ same | SdJwtTests.KbCallerFaults
JO-160 | ✅ same | SdJwtTests.KbCallerFaults
JO-161 | ✅ same | SdJwtTests.KbCallerFaults
JO-162 | ✅ same | JsonTests.ErrorTextQuotesAndCuts
