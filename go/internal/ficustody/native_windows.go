// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
    "context"
    "errors"
    "fmt"
    "os"
    "path/filepath"
    "strconv"
    "strings"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
)

// Inspection is a read-only, kernel-backed directory identity inventory. It
// is NOT itself a complete historical source or ownership/ACL authorization;
// that separately requires a durable journal anchor and protected root ACL.
type Inspection struct{
    Snapshot Snapshot
    DirectoriesVisited int
    EntriesVisited int
}

// InspectNativeCustodyDirectories gathers actual NTFS file-ID ancestry from
// opened handles and refuses reparse aliases or changed directory identities.
// It never walks file content, writes USN state, or changes checkpoints.
// Limit the directory count to avoid starving a production file server.
func InspectNativeCustodyDirectories(ctx context.Context,root string,maxDirectories int)(Inspection,error){
    if ctx==nil||maxDirectories<1||maxDirectories>100000{
        return Inspection{},errors.New("FI custody native directory inventory requires bounded context and directory count")
    }
    if !filepath.IsAbs(root)||strings.HasPrefix(root,`\\`){
        return Inspection{},errors.New("FI custody directory must be an absolute local NTFS path")
    }
    const scope="fi-custody-native-id-inventory"
    anchor,err:=ntfs.CollectPathStructural(ctx,scope,root,root)
    if err!=nil{return Inspection{},fmt.Errorf("FI native custody root: %w",err)}
    if err:=verifyNativeCustodyDirectory(anchor);err!=nil{return Inspection{},err}
    snapshot:=Snapshot{Volume:anchor.VolumeIdentity,Root:anchor.ObjectIdentity}
    inspectedEntries:=0
    const entriesPerDirectoryBudget=16
    type entry struct{path string;observation ntfs.Observation}
    entries:=[]entry{{root,anchor}}
    for cursor:=0;cursor<len(entries);cursor++{
        if err:=ctx.Err();err!=nil{return Inspection{},err}
        current:=entries[cursor]
        err:=ntfs.EnumerateObservedDirectory(ctx,current.path,current.observation,func(child string)error{
            // The initial native seed is a bounded one-shot operation. Avoid
            // scanning unbounded FI spool/queue files on a busy file server.
            // A truncated seed is never accepted as exclusion authority.
            if inspectedEntries>=maxDirectories*entriesPerDirectoryBudget{
                return errors.New("FI custody native seed entry budget exceeded; refuse incomplete NTFS ownership proof")
            }
            inspectedEntries++
            if err:=ctx.Err();err!=nil{return err}
            info,err:=os.Lstat(child)
            if err!=nil{return fmt.Errorf("FI custody item cannot be examined %q: %w",child,err)}
            if info.Mode()&os.ModeSymlink!=0{
                return fmt.Errorf("FI custody reparse/symlink item is not authorized: %q",child)
            }
            if !info.IsDir(){
                // USN source records name an NTFS object, not a path.
                // A hard-linked FI file could also have a name outside
                // the custody root. Seed such FILE_IDs as permanently
                // tainted instead of hiding its unrelated server changes.
                if !info.Mode().IsRegular(){
                    return fmt.Errorf("FI custody contains unsupported file type %q",child)
                }
                if len(snapshot.Tainted)>=maxDirectories{
                    return errors.New("FI custody native hardlink-taint inventory limit reached")
                }
                observed,err:=ntfs.CollectPathStructural(ctx,scope,root,child)
                if err!=nil{return fmt.Errorf("FI custody file identity %q: %w",child,err)}
                if observed.SubjectKind!=records.SubjectFile ||
                    observed.Reparse.State!=records.ReparseStateNotPresent ||
                    observed.VolumeIdentity!=anchor.VolumeIdentity{
                    return fmt.Errorf("FI custody file changed type/reparse/volume: %q",child)
                }
                links,err:=strconv.ParseUint(observed.Metadata.LinkCount,10,64)
                if err!=nil||links==0{
                    return fmt.Errorf("FI custody file native link count is unavailable: %q",child)
                }
                if links>1{
                    snapshot.Tainted=append(snapshot.Tainted,observed.ObjectIdentity)
                }
                return nil
            }
            if len(entries)>=maxDirectories{
                return errors.New("FI custody native directory limit reached; incomplete witness refused")
            }
            observed,err:=ntfs.CollectPathStructural(ctx,scope,root,child)
            if err!=nil{return fmt.Errorf("FI custody child directory %q: %w",child,err)}
            if err:=verifyNativeCustodyDirectory(observed);err!=nil{return err}
            if observed.VolumeIdentity!=anchor.VolumeIdentity||
                observed.ObjectIdentity==anchor.ObjectIdentity{
                return errors.New("FI custody directory changed NTFS volume or returned root identity")
            }
            if observed.ParentBinding.State!=records.ParentBindingPresent||
                observed.ParentBinding.ObjectIdentity==nil||
                *observed.ParentBinding.ObjectIdentity!=current.observation.ObjectIdentity{
                return fmt.Errorf("FI custody directory %q parent File-ID does not match observed parent",child)
            }
            snapshot.Directories=append(snapshot.Directories,DirectoryEdge{
                Directory:observed.ObjectIdentity,
                Parent:current.observation.ObjectIdentity,
            })
            entries=append(entries,entry{child,observed})
            return nil
        })
        if err!=nil{return Inspection{},err}
    }
    // A directory moved during enumeration must not supply an authoritative
    // seed edge. Reopen each identity, including the root, before returning.
    for _,entry:=range entries{
        if err:=ctx.Err();err!=nil{return Inspection{},err}
        latest,err:=ntfs.CollectPathStructural(ctx,scope,root,entry.path)
        if err!=nil{return Inspection{},err}
        if err:=verifyNativeCustodyDirectory(latest);err!=nil{return Inspection{},err}
        if latest.ObjectIdentity!=entry.observation.ObjectIdentity ||
            latest.VolumeIdentity!=entry.observation.VolumeIdentity ||
            !parentBindingEqual(latest.ParentBinding,entry.observation.ParentBinding){
            return Inspection{},fmt.Errorf("FI custody directory changed during native inspection: %q",entry.path)
        }
    }
    return Inspection{Snapshot:snapshot,DirectoriesVisited:len(entries),EntriesVisited:inspectedEntries},nil
}
func verifyNativeCustodyDirectory(o ntfs.Observation)error{
    if o.SubjectKind!=records.SubjectDirectory||
        o.Reparse.State!=records.ReparseStateNotPresent {
        return errors.New("FI custody native directory is not a non-reparse NTFS directory")
    }
    if err:=records.ValidateVolumeIdentity(o.VolumeIdentity);err!=nil{return err}
    return records.ValidateNTFSObjectIdentity(o.ObjectIdentity)
}
func parentBindingEqual(a,b records.ParentObjectBinding)bool{
    if a.State!=b.State||a.ReasonCode!=b.ReasonCode{return false}
    if (a.ObjectIdentity==nil)!=(b.ObjectIdentity==nil){return false}
    return a.ObjectIdentity==nil || *a.ObjectIdentity==*b.ObjectIdentity
}
