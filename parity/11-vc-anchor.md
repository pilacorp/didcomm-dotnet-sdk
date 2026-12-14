# 11. VC batch anchoring

ID | status | test name or reason
---|---|---
AN-A01 | ✅ same | AnchorBatchesTests.GoRootsAndDigests, GoWireFormat
AN-A02 | ✅ same | AnchorBatchesTests.GoWireFormat, EveryLeafOfEveryShapeVerifies
AN-A03 | ✅ same | AnchorBatchesTests.ForgedReceiptsAreRefused. Go has no receipt parser, only json tags; Receipt.FromJson reads a receipt as encoding/json does (ReceiptJsonIsReadAsGoReadsIt; a count beyond Int32 is refused, Go's int has 64 bits). A caller deserialising with Newtonsoft gets coercions Go refuses ("5" for leaf_count) and a refusal of null that Go reads as 0
AN-A04 | ✅ same | AnchorBatchesTests.ManagerLifecycle, ManagerRefusals (null store refused by the constructor, Go refuses on first use)
AN-A05 | ✅ same | AnchorBatchesTests.ManagerLifecycle, ManagerRefusals, GoWireFormat
AN-A06 | ✅ same | AnchorBatchesTests.GoRootsAndDigests; BatchNotFoundException, BatchConflictException
AN-001 | ✅ same | AnchorBatchesTests.ReceiptFromThirdLeaf
AN-002 | ✅ same | AnchorBatchesTests.ReceiptFromThirdLeaf
AN-003 | ✅ same | AnchorBatchesTests.BuildRefusals
AN-004 | ✅ same | AnchorBatchesTests.BuildRefusals, GoRootsAndDigests
AN-005 | ✅ same | AnchorBatchesTests.BuildRefusals
AN-006 | ✅ same | AnchorBatchesTests.BuildRefusals
AN-007 | ✅ same | AnchorBatchesTests.BuildRefusals
AN-008 | ✅ same | AnchorBatchesTests.BuildRefusals
AN-009 | ✅ same | AnchorBatchesTests.GoRootsAndDigests (values from Go)
AN-010 | ✅ same | AnchorBatchesTests.GoRootsAndDigests (values from Go)
AN-011 | ✅ same | AnchorBatchesTests.EveryLeafOfEveryShapeVerifies
AN-012 | ✅ same | AnchorBatchesTests.EveryLeafOfEveryShapeVerifies
AN-013 | ✅ same | AnchorBatchesTests.ForgedReceiptsAreRefused
AN-014 | ✅ same | AnchorBatchesTests.ForgedReceiptsAreRefused
AN-015 | ✅ same | AnchorBatchesTests.ForgedReceiptsAreRefused
AN-016 | ✅ same | AnchorBatchesTests.ForgedReceiptsAreRefused
AN-017 | ✅ same | AnchorBatchesTests.ForgedReceiptsAreRefused
AN-018 | ✅ same | AnchorBatchesTests.ForgedReceiptsAreRefused
AN-019 | ✅ same | AnchorBatchesTests.ForgedReceiptsAreRefused
AN-020 | ✅ same | AnchorBatchesTests.ForgedReceiptsAreRefused
AN-021 | ✅ same | AnchorBatchesTests.ForgedReceiptsAreRefused
AN-022 | ✅ same | AnchorBatchesTests.ManagerLifecycle
AN-023 | ✅ same | AnchorBatchesTests.ManagerLifecycle
AN-024 | ✅ same | AnchorBatchesTests.ManagerLifecycle
AN-025 | ✅ same | AnchorBatchesTests.ManagerLifecycle
AN-026 | ✅ same | AnchorBatchesTests.ManagerLifecycle
AN-027 | ✅ same | AnchorBatchesTests.ManagerLifecycle
AN-028 | ✅ same | AnchorBatchesTests.ManagerLifecycle
AN-029 | ✅ same | AnchorBatchesTests.ManagerRefusals
AN-030 | ✅ same | AnchorBatchesTests.ManagerRefusals
AN-031 | ✅ same | AnchorBatchesTests.ManagerRefusals
AN-032 | ✅ same | AnchorBatchesTests.ManagerRefusals
AN-033 | ✅ same | AnchorBatchesTests.ManagerRefusals
