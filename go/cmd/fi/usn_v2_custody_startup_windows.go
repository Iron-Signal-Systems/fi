// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import(
 "context"
 "errors"
 "fmt"
 "reflect"
 "strconv"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/usn"
)

// verifyV2NativeResumeJournal rejects an NTFS journal that changed ownership,
// wrapped past the persisted source cursor or jumped backward. A restart must
// replay exactly the already durable ancestry before suppressing any FI-only
// USN activity; it may NEVER silently reset to the current NextUSN.
func verifyV2NativeResumeJournal(
 group serviceUSNVolumeCapture,
 cursor usncapture.Cursor,
 journal records.USNJournalState,
)error{
 if err:=validateV2NativeSourceJournal(group,journal);err!=nil{return err}
 if cursor.ScopeID!=group.CaptureScopeID||
    cursor.JournalID!=group.JournalID||
    cursor.VolumeIdentity!=group.VolumeIdentity{
  return fmt.Errorf("%w: v2 native recovery cursor belongs to a different NTFS source",usncapture.ErrConflict)
 }
 at,err:=strconv.ParseUint(cursor.NextUSN,10,64)
 if err!=nil||strconv.FormatUint(at,10)!=cursor.NextUSN{
  return fmt.Errorf("%w: v2 custody cursor is not canonical",usncapture.ErrCorrupt)
 }
 first,_:=strconv.ParseUint(journal.FirstUSN,10,64)
 lowest,_:=strconv.ParseUint(journal.LowestValidUSN,10,64)
 head,_:=strconv.ParseUint(journal.NextUSN,10,64)
 if at<first||(lowest!=0&&at<lowest){
  return fmt.Errorf("%w: original FI v1 USN %d aged out before native recovery (first=%d lowest=%d)",
   usncapture.ErrGap,at,first,lowest)
 }
 if at>head{
  return fmt.Errorf("%w: original FI v1 USN %d ahead of current journal %d",
   usncapture.ErrConflict,at,head)
 }
 return nil
}

// recoverNativeV2SourceAtStartup repeats protected root ACL and FILE_ID proof
// against the native Windows kernel. The historical classifier itself is
// recovered only from ORIGINAL immutable source records, never today's tree.
// The caller must hold the exact per-volume owner for this entire operation
// and the subsequent worker lifetime. No automatic reseed is allowed.
func recoverNativeV2SourceAtStartup(
 ctx context.Context,
 value config.Config,group serviceUSNVolumeCapture,
 queueDir string,store *usncapture.Store,
 query captureQuery,
)(*ficustody.DeferredCapture,error){
 if ctx==nil||value.Collector.USNMode!="volume-source-v1"||
    store==nil||query==nil{
  return nil,errors.New("FI native first-release startup requires explicit source config and original owned queue")
 }
 nativeGUID,err:=usn.VerifyFirstReleaseCustodyWriterVolume(value)
 if err!=nil{return nil,err}
 if !strings.EqualFold(nativeGUID,group.VolumeIdentity.VolumeGUID){
  return nil,errors.New("FI native first-release source is not on the exact FI custody writer volume")
 }
 seed,err:=loadNativeV2SourceSeed(queueDir,group)
 if err!=nil{return nil,fmt.Errorf("FI v1 protected original seed is missing/changed: %w",err)}
 cursor:=store.CaptureCursor()
 if cursor.ScopeID!=seed.CaptureScopeID||cursor.JournalID!=seed.JournalID||
    cursor.VolumeIdentity!=seed.VolumeIdentity{
  return nil,fmt.Errorf("%w: native v2 original source cursor changed",usncapture.ErrConflict)
 }
 initial,err:=strconv.ParseUint(seed.NextUSN,10,64)
 if err!=nil{return nil,err}
 captured,err:=strconv.ParseUint(cursor.NextUSN,10,64)
 if err!=nil||captured<initial{
  return nil,fmt.Errorf("%w: native v2 source moved behind its historical seed",usncapture.ErrConflict)
 }
 state,witness,err:=store.RecoverCustodySnapshot()
 if err!=nil{return nil,err}
 if witness!=seed.WitnessSHA256||len(state)==0{
  return nil,errors.New("FI recovered custody evidence does not match originally protected seed")
 }
 if value.Storage.Layout==config.IndependentStorageLayout {
  version,hashes,err:=inspectNativeSeedCustody(value)
  if err!=nil{return nil,err}
  if seed.Version!=version||!reflect.DeepEqual(seed.ProtectedDACLHashes,hashes){
   return nil,fmt.Errorf("%w: independent native custody identity or ACL differs from original seed",usncapture.ErrConflict)
  }
 }else{
  if seed.Version!="fi-native-source-seed/1"{return nil,errors.New("FI legacy custody cannot adopt an independent source seed")}
 writerSID,err:=ficustody.CurrentWriterTokenSID()
 if err!=nil{return nil,err}
 paths:=[]string{
  value.Storage.CustodyRoot,value.Storage.USNCaptureDir,
  value.Storage.SpoolDir,value.Storage.StageDir,value.Storage.StateDir,
 }
 if len(paths)!=len(seed.ProtectedDACLHashes){
  return nil,errors.New("FI protected v2 writer-path witness incomplete")
 }
 for i,path:=range paths{
  if err:=ctx.Err();err!=nil{return nil,err}
  if i==2 {
   // Only storage.spool_dir may rotate its FILE_ID and DACL under the
   // exact FI sender/gMSA OWNER RIGHTS contract. The initial signed seed
   // remains immutable. Every other writer directory still requires its
   // original exact DACL hash and explicit writer ACE.
   if _,_,err:=ficustody.InspectOriginalOrRotatingSpoolACL(
    path,writerSID,seed.ProtectedDACLHashes[i],
   );err!=nil{
    return nil,fmt.Errorf("FI native protected spool ACL unauthorized at %q: %w",path,err)
   }
   continue
  }
  _,actual,err:=ficustody.InspectExclusiveCustodyACL(path,writerSID)
  if err!=nil||actual!=seed.ProtectedDACLHashes[i]{
   return nil,fmt.Errorf("FI native protected custody ACL changed at %q: %v",path,err)
  }
 }
 }
 current,err:=ntfs.CollectPathStructural(
  ctx,group.CaptureScopeID,value.Storage.CustodyRoot,value.Storage.CustodyRoot)
 if err!=nil{return nil,err}
 if current.SubjectKind!=records.SubjectDirectory||
    current.Reparse.State!=records.ReparseStateNotPresent||
    current.VolumeIdentity!=seed.VolumeIdentity||
    current.ObjectIdentity!=seed.NativeDirectorySnapshot.Root{
  return nil,fmt.Errorf("%w: current protected custody root FILE_ID/reparse or NTFS volume differs from source seed",usncapture.ErrConflict)
 }
 live,err:=query(ctx,group.CaptureScopeID,group.RepresentativeRoot)
 if err!=nil{return nil,err}
 if err:=verifyV2NativeResumeJournal(group,cursor,live);err!=nil{return nil,err}
 deferred,err:=ficustody.RecoverDeferredCapture(store)
 if err!=nil{return nil,err}
 if deferred.DurableUSN()!=cursor.NextUSN{
  return nil,errors.New("FI native first-release source recovery state differs from durable capture cursor")
 }
 // The FILE_ID and DACL checks above happen before any original USN cursor
 // is advanced. The service supervisor must still retain kernel ownership,
 // enforce disk reserve, and run processing/observation as separate lanes.
 return deferred,nil
}

