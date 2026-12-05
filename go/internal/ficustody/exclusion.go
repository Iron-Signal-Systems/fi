// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
// Package ficustody contains the source-side, conservative identity classifier.
// It has no privilege to move a source cursor or to sign exclusion evidence.
// Native code must establish the seed edges and custody root identity from
// opened NTFS handles; a path-prefix match must never establish membership.
package ficustody

import (
    "errors"
    "fmt"
    "strconv"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

const (
    attrDirectory uint64 = 0x10
    attrReparse uint64 = 0x400
    reasonDelete uint64 = 0x200
    reasonRenameOld uint64 = 0x1000
    reasonRenameNew uint64 = 0x2000
    reasonHardLink uint64 = 0x10000
    reasonReparse uint64 = 0x100000
    reasonSecurity uint64 = 0x800
)

// DirectoryEdge is a NATIVE-VERIFIED directory relationship at the source
// journal anchor, not a current-path guess or a USN-inferred baseline.
type DirectoryEdge struct{
    Directory records.NTFSObjectIdentity
    Parent records.NTFSObjectIdentity
}

// Snapshot is an immutable-by-convention input. Classify returns a NEW
// snapshot, so no evolving native membership is committed before the batch
// and its exclusion witness have been durably persisted.
type Snapshot struct{
    Volume records.VolumeIdentity
    Root records.NTFSObjectIdentity
    // AdditionalRoots is canonical native root inventory, not a path alias.
    // Omit it for legacy snapshots to preserve their exact persisted hashes.
    AdditionalRoots []records.NTFSObjectIdentity `json:",omitempty"`
    // ConfiguredRoots is a separate native source inventory. Retained
    // archives are recorded but never authorize active USN omission.
    ConfiguredRoots []records.USNAdditionalExclusionRoot `json:",omitempty"`
    Directories []DirectoryEdge
    Tainted []records.NTFSObjectIdentity
}

// Classification never implies that its verdict alone can omit source
// evidence. Its caller must publish the exact counted exclusion witness
// before advancing a durable source cursor.
type Classification struct{
    Retain []records.USNChangeObservation
    Excluded []records.USNChangeObservation
    Next Snapshot
}

func Classify(batch records.USNReadBatch, snapshot Snapshot)(Classification,error){
    if len(snapshot.ConfiguredRoots)!=0{return Classification{},errors.New("FI expanded inventory requires expanded classification and attestation")}
    return classifyNative(batch,snapshot,false)
}

// ClassifyExpanded is a staged classifier. Its caller must first admit
// the immutable installed seed and eventually persist a v3 receipt.
// A retained archive is evidence, not an active custody writer.
func ClassifyExpanded(batch records.USNReadBatch,snapshot Snapshot)(Classification,error){
    if len(snapshot.ConfiguredRoots)==0{return Classification{},errors.New("FI expanded classifier missing configured inventory")}
    return classifyNative(batch,snapshot,true)
}

func classifyNative(batch records.USNReadBatch, snapshot Snapshot, expanded bool)(Classification,error){
    var rejected Classification
    if err:=records.ValidateUSNReadBatch(batch);err!=nil{return rejected,err}
    if err:=records.ValidateVolumeIdentity(snapshot.Volume);err!=nil{return rejected,err}
    if batch.VolumeIdentity!=snapshot.Volume{
        return rejected,errors.New("FI custody source volume changed")
    }
    roots,err:=snapshotRootSet(snapshot)
    if err!=nil{return rejected,err}
    archives:=map[records.NTFSObjectIdentity]bool{}
    observed:=map[records.NTFSObjectIdentity]bool{}
    if expanded{
        var pool *records.NTFSObjectIdentity
        if len(snapshot.AdditionalRoots)==1{pool=&snapshot.AdditionalRoots[0]}
        if err:=records.ValidateUSNAdditionalExclusionRoots(snapshot.Root,pool,snapshot.ConfiguredRoots);err!=nil{return rejected,err}
        for _,root:=range snapshot.ConfiguredRoots{
            switch root.Role{
            case records.USNRootRetained:archives[root.Identity]=true
            case records.USNRootInstall,records.USNRootData:observed[root.Identity]=true
            case records.USNRootConfiguredStorage:roots[root.Identity]=true
            }

        }
    }
    edges:=make(map[records.NTFSObjectIdentity]records.NTFSObjectIdentity,len(snapshot.Directories))
    for _,edge:=range snapshot.Directories{
        if err:=records.ValidateNTFSObjectIdentity(edge.Directory);err!=nil{return rejected,err}
        if err:=records.ValidateNTFSObjectIdentity(edge.Parent);err!=nil{return rejected,err}
        if roots[edge.Directory] || archives[edge.Directory] || observed[edge.Directory] || edge.Directory==edge.Parent {
            return rejected,errors.New("FI custody root rebinding/cyclic seed edge")
        }
        if prev,ok:=edges[edge.Directory];ok && prev!=edge.Parent{
            return rejected,errors.New("FI custody seed directory has conflicting parents")
        }
        edges[edge.Directory]=edge.Parent
    }
    tainted:=make(map[records.NTFSObjectIdentity]bool,len(snapshot.Tainted))
    for _,id:=range snapshot.Tainted{
        if err:=records.ValidateNTFSObjectIdentity(id);err!=nil{return rejected,err}
        if roots[id]{return rejected,errors.New("FI custody root cannot be tainted")}
        tainted[id]=true
    }
    inCustody:=func(parent records.NTFSObjectIdentity)bool{
        seen:=make(map[records.NTFSObjectIdentity]bool,8)
        for depth:=0;depth<256;depth++{
            if tainted[parent]||archives[parent]{return false}
            if roots[parent]{return true}
            if seen[parent]{return false}
            seen[parent]=true
            next,ok:=edges[parent]
            if !ok{return false}
            parent=next
        }
        return false
    }
    out:=Classification{
        Retain:make([]records.USNChangeObservation,0,len(batch.Records)),
        Excluded:make([]records.USNChangeObservation,0),
    }
    for _,change:=range batch.Records{
        reason,err:=strconv.ParseUint(change.ReasonRaw,10,32)
        if err!=nil{return rejected,fmt.Errorf("invalid source USN reason: %w",err)}
        attrs,err:=strconv.ParseUint(change.FileAttributesRaw,10,32)
        if err!=nil{return rejected,fmt.Errorf("invalid source USN attributes: %w",err)}
        if roots[change.FileIdentity]{
            // Any change to the protected anchor is NOT invisible.
            return rejected,errors.New("FI custody root itself changed: identity witness must be re-established")
        }
        linkEvent:=reason&(reasonHardLink|reasonReparse)!=0
        securityChange:=reason&reasonSecurity!=0
        directory:=attrs&attrDirectory!=0
        reparsed:=attrs&attrReparse!=0
        parentInside:=inCustody(change.ParentIdentity)
        // We cannot prove that a hardlinked object has no alias outside the
        // custody tree from FILE_ID alone. Any such event permanently taints
        // this identity until a separately verified native reseed.
        // DACL/SACL mutation is a possible privilege boundary change.
        // It is never silently excluded. A changed FI directory loses
        // authorizing edges for its descendants until a new NATIVE proof.
        if linkEvent || reparsed || (securityChange && parentInside) {
            tainted[change.FileIdentity]=true
        }
        trusted:=parentInside && !archives[change.FileIdentity] && !observed[change.FileIdentity] && !tainted[change.FileIdentity] &&
            !linkEvent && !reparsed && !securityChange
        if trusted{
            out.Excluded=append(out.Excluded,change)
        }else{
            out.Retain=append(out.Retain,change)
        }
        // Update in event order AFTER deciding the recorded event; a
        // RenameNewName to outside custody invalidates all descendants by
        // severing their ancestor edge.
        if directory&&!archives[change.FileIdentity]&&!observed[change.FileIdentity]{
            switch {
            case reason&reasonDelete!=0:
                delete(edges,change.FileIdentity)
            case reason&reasonRenameOld!=0:
                // The current old-parent link remains until RenameNewName.
            case reason&reasonRenameNew!=0:
                if trusted {edges[change.FileIdentity]=change.ParentIdentity
                }else{delete(edges,change.FileIdentity)}
            case trusted:
                edges[change.FileIdentity]=change.ParentIdentity
            default:
                // An unverified directory edge cannot authorize a child.
                delete(edges,change.FileIdentity)
            }
        }else if _,existed:=edges[change.FileIdentity];existed{
            // A previously trusted directory stopped being reported as a
            // normal directory: invalidate descendants rather than guessing.
            delete(edges,change.FileIdentity)
        }
    }
    out.Next=Snapshot{Volume:snapshot.Volume,Root:snapshot.Root,
        AdditionalRoots:append([]records.NTFSObjectIdentity(nil),snapshot.AdditionalRoots...),
        ConfiguredRoots:append([]records.USNAdditionalExclusionRoot(nil),snapshot.ConfiguredRoots...),
        Directories:make([]DirectoryEdge,0,len(edges)),
        Tainted:make([]records.NTFSObjectIdentity,0,len(tainted))}
    // Stable ordering for sealed snapshots on disk and deterministic replay.
    ids:=make([]records.NTFSObjectIdentity,0,len(edges))
    for id:=range edges{ids=append(ids,id)}
    sortIdentities(ids)
    for _,id:=range ids{out.Next.Directories=append(out.Next.Directories,DirectoryEdge{id,edges[id]})}
    for id:=range tainted{out.Next.Tainted=append(out.Next.Tainted,id)}
    sortIdentities(out.Next.Tainted)
    return out,nil
}

// Comparator uses the exact NTFS method and file-reference/sequence strings.
// This is for deterministic persistence only, NOT ancestry inference.
func sortIdentities(ids []records.NTFSObjectIdentity){
    for i:=1;i<len(ids);i++{
        for j:=i;j>0;j--{
            a,b:=ids[j-1],ids[j]
            left:=a.MethodVersion+"\x00"+a.FileReferenceNumber+"\x00"+a.SequenceNumber
            right:=b.MethodVersion+"\x00"+b.FileReferenceNumber+"\x00"+b.SequenceNumber
            if left<=right{break}
            ids[j-1],ids[j]=ids[j],ids[j-1]
        }
    }
}

// The current bounded layout permits one working root and one separate
// sender pool per physical volume. Keep the primary root stable and
// reject duplicates, invalid identities or unreviewed extra roots.
func snapshotRootSet(s Snapshot)(map[records.NTFSObjectIdentity]bool,error){
 if err:=records.ValidateNTFSObjectIdentity(s.Root);err!=nil{return nil,err}
 if len(s.AdditionalRoots)>1{return nil,errors.New("FI custody root inventory exceeds bounded layout")}
 roots:=map[records.NTFSObjectIdentity]bool{s.Root:true}
 for _,id:=range s.AdditionalRoots{
  if err:=records.ValidateNTFSObjectIdentity(id);err!=nil{return nil,err}
  if roots[id]{return nil,errors.New("FI custody root inventory aliases a native identity")}
  roots[id]=true
 }
 return roots,nil
}
