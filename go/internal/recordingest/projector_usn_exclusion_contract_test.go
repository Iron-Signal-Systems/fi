// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package recordingest

import(
    "bytes"
    "context"
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "io"
    "os"
    "strings"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

func localExclusionPair()(
    usnVolumeHeaderPayload,records.USNCustodyExclusionReceipt){
    volume:=records.VolumeIdentity{
        MethodVersion:"windows-file-id-info-ntfs/0.1",
        VolumeGUID:"\\\\?\\Volume{12345678-1234-1234-1234-123456789abc}\\",
        VolumeSerial:"123456789",
    }
    seed:="fi-volume-usn-capture/1\x00"+volume.MethodVersion+"\x00"+
        strings.ToLower(volume.VolumeGUID)+"\x00"+volume.VolumeSerial
    d:=sha256.Sum256([]byte(seed))
    scope:="volume-"+hex.EncodeToString(d[:16])
    receipt:=records.USNCustodyExclusionReceipt{
        Version:records.USNCustodyExclusionVersion,
        ObservedAt:"2026-11-29T19:30:00.000000000Z",
        CaptureScopeID:scope,JournalID:"7",
        VolumeIdentity:volume,StartUSN:"100",NextUSN:"200",
        OriginalReadSHA256:strings.Repeat("a",64),
        RetainedBatchSHA256:strings.Repeat("b",64),
        ExcludedRecordsSHA256:strings.Repeat("c",64),
        OriginalRecordCount:10,RetainedRecordCount:8,ExcludedRecordCount:2,
        Policy:records.USNCustodyExclusionVerified,
        CustodyRootIdentity:&records.NTFSObjectIdentity{
            MethodVersion:"windows-file-id-info-ntfs/0.1",
            FileReferenceNumber:"5",SequenceNumber:"1",
        },
        NativeWitnessSHA256:strings.Repeat("d",64),
        BeforeStateSHA256:strings.Repeat("e",64),
        AfterStateSHA256:strings.Repeat("f",64),
    }
    h:=usnVolumeHeaderPayload{
        Version:USNVolumeWithExclusionsVersion,
        CaptureScopeID:scope,JournalID:"7",VolumeIdentity:volume,
        StartUSN:"100",NextUSN:"200",
        SourceBatchSHA256:receipt.RetainedBatchSHA256,
        SourceRecordCount:receipt.RetainedRecordCount,
    }
    return h,receipt
}
func TestFirstReleaseV1VolumeSourceRequiresExactSignedExclusionBinding(t *testing.T){
    h,r:=localExclusionPair()
    if err:=validateUSNVolumeExclusionBinding(h,r);err!=nil{t.Fatal(err)}
    cases:=map[string]func(*usnVolumeHeaderPayload,*records.USNCustodyExclusionReceipt){
        "unreleased-second-source-version":func(h *usnVolumeHeaderPayload,r *records.USNCustodyExclusionReceipt){
            h.Version="fi-usn-volume-source/2"
        },
        "hidden-excluded-event":func(h *usnVolumeHeaderPayload,r *records.USNCustodyExclusionReceipt){
            r.ExcludedRecordCount--
        },
        "header-claims-original-count":func(h *usnVolumeHeaderPayload,r *records.USNCustodyExclusionReceipt){
            h.SourceRecordCount=r.OriginalRecordCount
        },
        "different-journal":func(h *usnVolumeHeaderPayload,r *records.USNCustodyExclusionReceipt){
            h.JournalID="8"
        },
        "different-volume":func(h *usnVolumeHeaderPayload,r *records.USNCustodyExclusionReceipt){
            h.VolumeIdentity.VolumeSerial="99"
        },
        "different-interval":func(h *usnVolumeHeaderPayload,r *records.USNCustodyExclusionReceipt){
            h.StartUSN="101"
        },
        "different-signed-retained-hash":func(h *usnVolumeHeaderPayload,r *records.USNCustodyExclusionReceipt){
            h.SourceBatchSHA256=strings.Repeat("f",64)
        },
    }
    for name,mutate:=range cases{
        t.Run(name,func(t *testing.T){
            hh,rr:=localExclusionPair()
            mutate(&hh,&rr)
            if err:=validateUSNVolumeExclusionBinding(hh,rr);err==nil{
                t.Fatal("altered source/header binding accepted")
            }
        })
    }
}
func TestRealWindowsGoTypeExclusionWireFixture(t *testing.T){
    path:=os.Getenv("FI_WINDOWS_EXCLUSION_FIXTURE")
    if path==""{t.Skip("native source fixture only in SHA-pinned cross-branch CI")}
    raw,err:=os.ReadFile(path)
    if err!=nil{t.Fatal(err)}
    var receipt records.USNCustodyExclusionReceipt
    decoder:=json.NewDecoder(bytes.NewReader(raw))
    decoder.DisallowUnknownFields()
    if err:=decoder.Decode(&receipt);err!=nil{t.Fatal(err)}
    var extra any
    if err:=decoder.Decode(&extra);err!=io.EOF{
        t.Fatal("actual Windows source receipt has trailing data")
    }
    if err:=records.ValidateUSNCustodyExclusionReceipt(receipt);err!=nil{t.Fatal(err)}
    if receipt.Policy!=records.USNCustodyExclusionVerified||
        receipt.OriginalRecordCount!=3||
        receipt.RetainedRecordCount!=1||
        receipt.ExcludedRecordCount!=2{
        t.Fatalf("Windows real Go types did not preserve source exclusions: %+v",receipt)
    }
    h:=usnVolumeHeaderPayload{
        Version:USNVolumeWithExclusionsVersion,
        CaptureScopeID:receipt.CaptureScopeID,JournalID:receipt.JournalID,
        VolumeIdentity:receipt.VolumeIdentity,
        StartUSN:receipt.StartUSN,NextUSN:receipt.NextUSN,
        SourceBatchSHA256:receipt.RetainedBatchSHA256,
        SourceRecordCount:receipt.RetainedRecordCount,
    }
    if err:=validateUSNVolumeExclusionBinding(h,receipt);err!=nil{t.Fatal(err)}
}

func TestMultiRootExclusionHeaderBindingAndProjectionGate(t *testing.T){
 h,r:=localExclusionPair()
 r.Version=records.USNCustodyExclusionMultiRootVersion
 r.Policy=records.USNCustodyExclusionMultiRoot
 r.SenderPoolRootIdentity=&records.NTFSObjectIdentity{MethodVersion:r.CustodyRootIdentity.MethodVersion,FileReferenceNumber:"6",SequenceNumber:"1"}
 if err:=validateUSNVolumeExclusionBinding(h,r);err!=nil{t.Fatal(err)}
 wrong:=h;wrong.SourceRecordCount=r.OriginalRecordCount
 if err:=validateUSNVolumeExclusionBinding(wrong,r);err==nil{t.Fatal("multi-root receipt concealed missing retained records")}
 // nil SQL transaction is intentional: even a valid receipt cannot
 // invoke a projector outside its owning SQL transaction.
 err:=projectUSNCustodyExclusion(context.Background(),nil,"source",1,h.CaptureScopeID,r)
 if err==nil||!strings.Contains(err.Error(),"requires owning SQL transaction"){t.Fatalf("projection gate: %v",err)}
}

func TestActualWindowsMultiRootExclusionWireFixture(t *testing.T){
 path:=os.Getenv("FI_WINDOWS_MULTIROOT_EXCLUSION_FIXTURE")
 if path==""{t.Skip("native source fixture only in SHA-pinned cross-branch CI")}
 raw,err:=os.ReadFile(path);if err!=nil{t.Fatal(err)}
 var r records.USNCustodyExclusionReceipt
 decoder:=json.NewDecoder(bytes.NewReader(raw))
 decoder.DisallowUnknownFields()
 if err:=decoder.Decode(&r);err!=nil{t.Fatal(err)}
 var extra any
 if err:=decoder.Decode(&extra);err!=io.EOF{t.Fatal("trailing receipt content")}
 if err:=records.ValidateUSNCustodyExclusionReceipt(r);err!=nil{t.Fatal(err)}
 if r.Version!=records.USNCustodyExclusionMultiRootVersion||r.Policy!=records.USNCustodyExclusionMultiRoot||
  r.CustodyRootIdentity==nil||r.CustodyRootIdentity.FileReferenceNumber!="5"||
  r.SenderPoolRootIdentity==nil||r.SenderPoolRootIdentity.FileReferenceNumber!="6"||
  r.OriginalRecordCount!=3||r.RetainedRecordCount!=1||r.ExcludedRecordCount!=2{t.Fatalf("actual Windows dual-root receipt differs: %+v",r)}
 h:=usnVolumeHeaderPayload{Version:USNVolumeWithExclusionsVersion,CaptureScopeID:r.CaptureScopeID,JournalID:r.JournalID,VolumeIdentity:r.VolumeIdentity,StartUSN:r.StartUSN,NextUSN:r.NextUSN,SourceBatchSHA256:r.RetainedBatchSHA256,SourceRecordCount:r.RetainedRecordCount}
 if err:=validateUSNVolumeExclusionBinding(h,r);err!=nil{t.Fatal(err)}
}

func TestExpandedExclusionHeaderBindingAndProjectionGate(t *testing.T){
 for _,pool:=range []bool{false,true}{
  h,r:=localExclusionPair()
  r.Version=records.USNCustodyExclusionExpandedVersion
  r.Policy=records.USNCustodyExclusionExpanded
  if pool{r.SenderPoolRootIdentity=&records.NTFSObjectIdentity{MethodVersion:r.CustodyRootIdentity.MethodVersion,FileReferenceNumber:"6",SequenceNumber:"1"}}
  if err:=validateUSNVolumeExclusionBinding(h,r);err!=nil{t.Fatal(err)}
  err:=projectUSNCustodyExclusion(context.Background(),nil,"source",1,h.CaptureScopeID,r)
  if err==nil||!strings.Contains(err.Error(),"requires owning SQL transaction"){t.Fatalf("expanded SQL transaction gate: %v",err)}
  wrong:=h;wrong.SourceRecordCount=r.OriginalRecordCount
  if err:=validateUSNVolumeExclusionBinding(wrong,r);err==nil{t.Fatal("expanded policy concealed retained count mismatch")}
  wrong=h;wrong.NextUSN="201"
  if err:=validateUSNVolumeExclusionBinding(wrong,r);err==nil{t.Fatal("expanded policy lost original interval")}
  r.NativeWitnessSHA256=""
  if err:=validateUSNVolumeExclusionBinding(h,r);err==nil{t.Fatal("expanded policy admitted without witness")}
 }
}

func readActualWindowsExpandedReceipt(t *testing.T,path string)records.USNCustodyExclusionReceipt{
 t.Helper()
 raw,err:=os.ReadFile(path);if err!=nil{t.Fatal(err)}
 var r records.USNCustodyExclusionReceipt
 decoder:=json.NewDecoder(bytes.NewReader(raw));decoder.DisallowUnknownFields()
 if err:=decoder.Decode(&r);err!=nil{t.Fatal(err)}
 var extra any
 if err:=decoder.Decode(&extra);err!=io.EOF{t.Fatal("trailing Windows expanded receipt data")}
 if err:=records.ValidateUSNCustodyExclusionReceipt(r);err!=nil{t.Fatal(err)}
 if r.Version!=records.USNCustodyExclusionExpandedVersion||r.Policy!=records.USNCustodyExclusionExpanded||r.OriginalRecordCount!=3||r.RetainedRecordCount!=1||r.ExcludedRecordCount!=2||r.StartUSN!="100"||r.NextUSN!="300"||r.CustodyRootIdentity==nil||r.CustodyRootIdentity.FileReferenceNumber!="5"||r.SenderPoolRootIdentity!=nil{t.Fatalf("unexpected durable Windows v3 receipt: %+v",r)}
 return r
}
func TestActualWindowsExpandedExclusionWireFixture(t *testing.T){
 path:=os.Getenv("FI_WINDOWS_EXPANDED_EXCLUSION_FIXTURE")
 if path==""{t.Skip("SHA-pinned Windows durable emitter fixture not selected")}
 r:=readActualWindowsExpandedReceipt(t,path)
 h:=usnVolumeHeaderPayload{Version:USNVolumeWithExclusionsVersion,CaptureScopeID:r.CaptureScopeID,JournalID:r.JournalID,VolumeIdentity:r.VolumeIdentity,StartUSN:r.StartUSN,NextUSN:r.NextUSN,SourceBatchSHA256:r.RetainedBatchSHA256,SourceRecordCount:r.RetainedRecordCount}
 if err:=validateUSNVolumeExclusionBinding(h,r);err!=nil{t.Fatal(err)}
}
