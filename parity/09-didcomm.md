DM-A01 | ✅ same | Ecdh.GetFromKeys; DidCommTests
DM-A02 | ✅ same | Encryptor.Encrypt; DidCommTests
DM-A03 | ✅ same | Decryptor.DecryptJwe, JWE; DidCommTests
DM-A04 | ✅ same | AesGcmHelper.EncryptAesGcm; DidCommTests
DM-A05 | ✅ same | JweBuilder.BuildJwe, JweModel; DidCommTests
DM-001 | ✅ same | DidCommTests.SharedSecretMatchesGo
DM-002 | ✅ same | DidCommTests.SharedSecretMatchesGo
DM-003 | ✅ same | DidCommTests.SharedSecretMatchesGo
DM-004 | ✅ same | DidCommTests.BadKeysAreRefused
DM-005 | ❌ differs | deliberate, only for a scalar that reduces to 0 (empty, 0, n): Go returns 32 zero bytes, .NET errors. All other lengths and values match Go
DM-006 | ✅ same | DidCommTests.EnvelopeMatchesGoBytes
DM-007 | ✅ same | DidCommTests.EnvelopeMatchesGoBytes; DecryptorTests.AnySplitOfCiphertextAndTag
DM-008 | ✅ same | DidCommTests.EnvelopeMatchesGoBytes
DM-009 | ✅ same | DidCommTests.DecryptsGoMessages + Go decrypted 20 .NET messages (non-UTF-8 plaintext from Go would be replaced by U+FFFD)
DM-010 | ✅ same | DidCommTests.NotAJweIsRefused. Edge: for a repeated member whose last value is null Go keeps the earlier value, .NET takes null and fails to decrypt
DM-011 | ✅ same | DidCommTests.BadKeysAndIvAreErrors, DecryptorTests.TamperedTagIsRefused
DM-012 | ✅ same | DidCommTests.ProtectedHeaderIsNotRead
DM-013 | ✅ same | DidCommTests.BadKeysAndIvAreErrors
DM-014 | ✅ same | DecryptorTests.NonCanonicalBase64UrlIsRefused (also refuses CR/LF and non-zero trailing bits, which Go tolerates: earlier decision DI-1b)
DM-015 | ✅ same | DidCommTests.BadKeysAndIvAreErrors
DM-016 | ✅ same | DidCommTests.BadKeysAndIvAreErrors
DM-017 | ✅ same | DidCommTests.LegacyMessagesAreRefusedAsByGo (confirmed by running Go v1.14.1): the legacy format is not readable
