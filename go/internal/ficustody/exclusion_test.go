// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package ficustody

import (
    "reflect"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

func fixtureIdentity(n string)records.NTFSObjectIdentity{
    return records.NTFSObjectIdentity{
        MethodVersion:"windows-file-id-info-ntfs/0.1",
        FileReferenceNumber:n,SequenceNumber:"1",
    }
}
func fixtureVolume()records.VolumeIdentity{
    return records.VolumeIdentity{
        MethodVersion:"windows-file-id-info-ntfs/0.1",
        VolumeGUID:"\\\\?\\Volume{12345678-1234-1234-1234-123456789abc}\\",
        VolumeSerial:"123456789",
    }
}
func fixtureChange(file,parent,usn,reason,attrs string)records.USNChangeObservation{
    return records.USNChangeObservation{
        MajorVersion:"2",MinorVersion:"0",
        FileIdentity:fixtureIdentity(file),ParentIdentity:fixtureIdentity(parent),
        USN:usn,Timestamp:"2026-11-29T19:00:00.000000000Z",
        ReasonRaw:reason,SourceInfoRaw:"0",SecurityID:"0",
        FileAttributesRaw:attrs,FileNameUTF16LEBase64URL:"ZgA",
        ReasonNames:[]string{},
    }
}
func fixtureBatch(events ...records.USNChangeObservation)records.USNReadBatch{
    return records.USNReadBatch{
        ObservedAt:"2026-11-29T19:00:01.000000000Z",
        CollectionMethod:"WindowsNTFSUSNJournalV0",
        ScopeID:"volume-test",VolumeIdentity:fixtureVolume(),
        JournalID:"1",StartUSN:"100",NextUSN:"500",
        Records:events,
    }
}
func TestCustodyClassificationRetainsOutsideAndExcludesVerifiedAncestry(t *testing.T){
    root:=fixtureIdentity("5")
    snapshot:=Snapshot{Volume:fixtureVolume(),Root:root,
        Directories:[]DirectoryEdge{{Directory:fixtureIdentity("10"),Parent:root}}}
    batch:=fixtureBatch(
        fixtureChange("20","10","101","256","32"), // file under established custody child
        fixtureChange("21","1","102","256","32"),  // ordinary server file
        fixtureChange("30","10","103","256","16"), // FI new directory
        fixtureChange("31","30","104","256","32"), // FI file under new child
    )
    got,err:=Classify(batch,snapshot)
    if err!=nil{t.Fatal(err)}
    if len(got.Excluded)!=3 || len(got.Retain)!=1 ||
        got.Retain[0].USN!="102"{
        t.Fatalf("wrong custody classification: excluded=%d retained=%+v",len(got.Excluded),got.Retain)
    }
    if len(snapshot.Directories)!=1 {t.Fatal("classification mutated original durable snapshot")}
    got2,err:=Classify(batch,snapshot)
    if err!=nil||!reflect.DeepEqual(got,got2){
        t.Fatalf("source replay not deterministic: %v",err)
    }
}
func TestCustodyClassificationRenameOutsideInvalidatesDescendants(t *testing.T){
    root:=fixtureIdentity("5")
    snapshot:=Snapshot{Volume:fixtureVolume(),Root:root,
        Directories:[]DirectoryEdge{{fixtureIdentity("10"),root},
            {fixtureIdentity("30"),fixtureIdentity("10")}}}
    batch:=fixtureBatch(
        fixtureChange("30","10","101","4096","16"), // rename old inside
        fixtureChange("30","1","102","8192","16"),  // rename new outside
        fixtureChange("40","30","103","2","32"),   // descendant now outside
    )
    got,err:=Classify(batch,snapshot)
    if err!=nil{t.Fatal(err)}
    if len(got.Excluded)!=1||len(got.Retain)!=2{
        t.Fatalf("move across custody boundary was hidden: %+v",got)
    }
    next:=fixtureBatch(fixtureChange("41","30","110","256","32"))
    after,err:=Classify(next,got.Next)
    if err!=nil||len(after.Retain)!=1{
        t.Fatalf("directory move did not persistently sever custody ancestry: %v %+v",err,after)
    }
}
func TestCustodyClassificationTaintsHardLinksAndReparse(t *testing.T){
    root:=fixtureIdentity("5")
    snapshot:=Snapshot{Volume:fixtureVolume(),Root:root,
        Directories:[]DirectoryEdge{{fixtureIdentity("10"),root}}}
    batch:=fixtureBatch(
        fixtureChange("20","10","101","65536","32"), // hardlink mutation
        fixtureChange("20","10","102","2","32"),     // remains tainted
        fixtureChange("30","10","103","1048576","1040"), // reparse change
        fixtureChange("31","30","104","2","32"),     // cannot follow reparse
    )
    got,err:=Classify(batch,snapshot)
    if err!=nil{t.Fatal(err)}
    if len(got.Retain)!=4||len(got.Excluded)!=0{
        t.Fatalf("dangerous hardlink or reparse was excluded: %+v",got)
    }
}
func TestCustodyClassificationFailsOnForeignVolumeAndRootMutation(t *testing.T){
    root:=fixtureIdentity("5")
    snapshot:=Snapshot{Volume:fixtureVolume(),Root:root}
    if _,err:=Classify(fixtureBatch(fixtureChange("5","1","101","2","16")),snapshot);err==nil{
        t.Fatal("custody anchor mutation silently hidden")
    }
    foreign:=fixtureBatch(fixtureChange("21","1","101","256","32"))
    foreign.VolumeIdentity.VolumeSerial="777"
    if _,err:=Classify(foreign,snapshot);err==nil{
        t.Fatal("different NTFS source volume accepted")
    }
    cyclic:=Snapshot{Volume:fixtureVolume(),Root:root,
        Directories:[]DirectoryEdge{{fixtureIdentity("10"),fixtureIdentity("10")}}}
    if _,err:=Classify(fixtureBatch(fixtureChange("20","10","101","2","32")),cyclic);err==nil{
        t.Fatal("cyclic native directory edge accepted")
    }
}

// A SYSTEM or Administrator DACL change under custody is not an FI-created
// event. It must be visible, and a changed directory must not continue
// authorizing its descendants by stale parent FILE_ID ancestry.
func TestCustodySecurityChangeInvalidatesFIOnlyClaim(t *testing.T){
    root:=fixtureIdentity("5")
    snapshot:=Snapshot{Volume:fixtureVolume(),Root:root,
        Directories:[]DirectoryEdge{
            {fixtureIdentity("10"),root},
            {fixtureIdentity("30"),fixtureIdentity("10")},
        }}
    batch:=fixtureBatch(
        fixtureChange("30","10","101","2048","16"), // USN_SECURITY_CHANGE
        fixtureChange("40","30","102","2","32"),   // child now untrusted
        fixtureChange("41","10","103","2","32"),   // separate FI child
    )
    out,err:=Classify(batch,snapshot)
    if err!=nil{t.Fatal(err)}
    if len(out.Retain)!=2||len(out.Excluded)!=1||
        out.Retain[0].USN!="101"||out.Retain[1].USN!="102"{
        t.Fatalf("source suppressed changed NTFS DACL ancestry: %+v",out)
    }
    follow,err:=Classify(fixtureBatch(fixtureChange("42","30","110","2","32")),out.Next)
    if err!=nil||len(follow.Retain)!=1{
        t.Fatalf("stale protected-custody directory ancestry granted hidden exclusion: %+v %v",follow,err)
    }
}
