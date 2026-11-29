// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package records

import(
  "crypto/sha256"
  "encoding/hex"
  "strings"
  "testing"
)

func exclusionFixture()USNCustodyExclusionReceipt{
  volume:=VolumeIdentity{
    MethodVersion:"windows-file-id-info-ntfs/0.1",
    VolumeGUID:"\\\\?\\Volume{12345678-1234-1234-1234-123456789abc}\\",
    VolumeSerial:"123456789",
  }
  seed:="fi-volume-usn-capture/1\x00"+volume.MethodVersion+"\x00"+
    strings.ToLower(volume.VolumeGUID)+"\x00"+volume.VolumeSerial
  digest:=sha256.Sum256([]byte(seed))
  return USNCustodyExclusionReceipt{
    Version:USNCustodyExclusionVersion,
    ObservedAt:"2026-11-29T19:30:00.000000000Z",
    CaptureScopeID:"volume-"+hex.EncodeToString(digest[:16]),
    VolumeIdentity:volume,JournalID:"9876",
    StartUSN:"100",NextUSN:"200",
    OriginalReadSHA256:strings.Repeat("a",64),
    RetainedBatchSHA256:strings.Repeat("b",64),
    ExcludedRecordsSHA256:strings.Repeat("c",64),
    OriginalRecordCount:10,RetainedRecordCount:10,
    Policy:USNCustodyExclusionNone,
  }
}
func TestUSNCustodyExclusionReceiptNoFIRecords(t *testing.T){
  receipt:=exclusionFixture()
  if err:=ValidateUSNCustodyExclusionReceipt(receipt);err!=nil{t.Fatal(err)}
  receipt.ExcludedRecordCount=1
  if err:=ValidateUSNCustodyExclusionReceipt(receipt);err==nil{
    t.Fatal("None policy hid event")
  }
}
func TestUSNCustodyExclusionReceiptVerifiedAttestation(t *testing.T){
  receipt:=exclusionFixture()
  receipt.OriginalRecordCount=10
  receipt.RetainedRecordCount=8
  receipt.ExcludedRecordCount=2
  receipt.Policy=USNCustodyExclusionVerified
  receipt.CustodyRootIdentity=&NTFSObjectIdentity{
    MethodVersion:"windows-file-id-info-ntfs/0.1",
    FileReferenceNumber:"5",SequenceNumber:"1",
  }
  receipt.NativeWitnessSHA256=strings.Repeat("d",64)
  receipt.BeforeStateSHA256=strings.Repeat("e",64)
  receipt.AfterStateSHA256=strings.Repeat("f",64)
  if err:=ValidateUSNCustodyExclusionReceipt(receipt);err!=nil{t.Fatal(err)}
  cases:=map[string]func(*USNCustodyExclusionReceipt){
    "lost-events":func(x *USNCustodyExclusionReceipt){x.RetainedRecordCount--},
    "more-than-original":func(x *USNCustodyExclusionReceipt){x.ExcludedRecordCount=11},
    "bad-native-witness":func(x *USNCustodyExclusionReceipt){x.NativeWitnessSHA256=""},
    "bad-root":func(x *USNCustodyExclusionReceipt){x.CustodyRootIdentity=nil},
    "wrong-volume":func(x *USNCustodyExclusionReceipt){x.VolumeIdentity.VolumeSerial="7"},
    "mixed-source":func(x *USNCustodyExclusionReceipt){x.CaptureScopeID="volume-00000000000000000000000000000000"},
    "bad-start":func(x *USNCustodyExclusionReceipt){x.StartUSN="0100"},
    "bad-end":func(x *USNCustodyExclusionReceipt){x.NextUSN="100"},
    "bad-digest":func(x *USNCustodyExclusionReceipt){x.ExcludedRecordsSHA256=strings.Repeat("g",64)},
    "bad-policy":func(x *USNCustodyExclusionReceipt){x.Policy="FileNamePrefix"},
  }
  for name,modify:=range cases{
    t.Run(name,func(t *testing.T){
      v:=receipt
      modify(&v)
      if err:=ValidateUSNCustodyExclusionReceipt(v);err==nil{
        t.Fatal("altered source exclusion evidence accepted")
      }
    })
  }
}
