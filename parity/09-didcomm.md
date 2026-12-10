DM-A01 | ✅ same | Ecdh.GetFromKeys; DidCommTests
DM-A02 | ✅ same | Encryptor.Encrypt; DidCommTests
DM-A03 | ✅ same | Decryptor.DecryptJwe, JWE; DidCommTests
DM-A04 | ✅ same | AesGcmHelper.EncryptAesGcm; DidCommTests
DM-A05 | ✅ same | JweBuilder.BuildJwe, JweModel; DidCommTests
DM-001 | ✅ same | DidCommTests.SharedSecretMatchesGo
DM-002 | ✅ same | DidCommTests.SharedSecretMatchesGo
DM-003 | ✅ same | DidCommTests.SharedSecretMatchesGo
DM-004 | ✅ same | DidCommTests.BadKeysAreRefused
DM-005 | ✅ same | DidCommTests.UnusualPrivateKeys, ZeroScalar (all-zero secret for a scalar that reduces to 0). Strictness: GetFromKeys(..., refuseZeroKey: true)
DM-006 | ✅ same | DidCommTests.EnvelopeMatchesGoBytes
DM-007 | ✅ same | DidCommTests.EnvelopeMatchesGoBytes; DecryptorTests.AnySplitOfCiphertextAndTag
DM-008 | ✅ same | DidCommTests.EnvelopeMatchesGoBytes
DM-009 | ✅ same | DidCommTests.DecryptsGoMessages + Go decrypted 20 .NET messages; DecryptJwe reads the plaintext as UTF-8 (a non-UTF-8 byte becomes U+FFFD), Decryptor.DecryptJweBytes returns the bytes exactly as Go's string does (DecryptorTests.DecryptJweBytes_ReturnsGoPlaintextExactly_AndTheStringApiReplacesBadBytes)
DM-010 | ✅ same | DidCommTests.NotAJweIsRefused. A repeated member whose last value is null keeps the earlier one, as Go (GoRepeatedMembersTests)
DM-011 | ✅ same | DidCommTests.BadKeysAndIvAreErrors, DecryptorTests.TamperedTagIsRefused
DM-012 | ✅ same | DidCommTests.ProtectedHeaderIsNotRead
DM-013 | ✅ same | DidCommTests.BadKeysAndIvAreErrors
DM-014 | ✅ same | DecryptorTests.NonCanonicalBase64UrlIsRefused ; GoBase64Tests.JweParts (CR/LF and non-zero trailing bits pass as in Go; where Go exits the process .NET throws)
DM-015 | ✅ same | DidCommTests.BadKeysAndIvAreErrors
DM-016 | ✅ same | DidCommTests.BadKeysAndIvAreErrors
DM-017 | ✅ same | DidCommTests.LegacyMessagesAreRefusedAsByGo (confirmed by running Go v1.14.1): the legacy format is not readable
