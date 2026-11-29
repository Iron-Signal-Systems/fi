// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import(
 "bytes"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "reflect"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"

)

const nativeV2SeedFilename="native-v2-protected-custody.json"
const nativeV2SeedMaxBytes=4<<20

// persistNativeV2SourceSeed seals the EXACT native seed already checked under
// the exclusive source-volume owner. This is a one-time internal primitive,
// not a user-facing reset command or permission to enable FICollector v2.
// The original cursor must be established separately and must never rebase.
func persistNativeV2SourceSeed(
 queueDir string,group serviceUSNVolumeCapture,seed nativeV2Seed,
)error{
 if err:=verifyNativeV2SeedEnvelope(seed,group);err!=nil{return err}
 if !filepath.IsAbs(queueDir){
  return errors.New("FI v2 native seed queue must be absolute")
 }
 info,err:=os.Lstat(queueDir)
 if err!=nil{return err}
 if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{
  return errors.New("FI native protected seed directory is not real")
 }
 // A hash-only sidecar cannot bootstrap a source. Both original durable
 // cursors and the native classifier snapshot MUST already be initialized
 // to this exact journal boundary. Any partly constructed or aged queue
 // remains blocked, never silently adopted.
 store,err:=usncapture.Open(queueDir,usncapture.DefaultMaxPendingBytes)
 if err!=nil{return fmt.Errorf("FI native v2 seed requires original durable capture queue: %w",err)}
 captured:=store.CaptureCursor()
 processed:=store.ProcessingCursor()
 if captured.ScopeID!=seed.CaptureScopeID||
    captured.JournalID!=seed.JournalID||
    captured.VolumeIdentity!=seed.VolumeIdentity||
    captured.NextUSN!=seed.NextUSN||!reflect.DeepEqual(captured,processed){
  return errors.New("FI v2 native seed has no identical empty capture and processed cursors")
 }
 observed,err:=usncapture.OpenObservationLedger(store)
 if err!=nil{return fmt.Errorf("FI v2 native seed missing independent original observation cursor: %w",err)}
 if !reflect.DeepEqual(observed.Cursor(),captured){
  return errors.New("FI v2 native seed observation cursor differs from original journal")
 }
 rawState,witness,err:=store.RecoverCustodySnapshot()
 if err!=nil{return fmt.Errorf("FI v2 native seed has no committed original classifier snapshot: %w",err)}
 var original ficustody.Snapshot
 if err:=json.Unmarshal(rawState,&original);err!=nil{return err}
 if witness!=seed.WitnessSHA256||
    !reflect.DeepEqual(original,seed.NativeDirectorySnapshot){
  return errors.New("FI original native v2 classifier state differs from protected seed")
 }
 path:=filepath.Join(queueDir,nativeV2SeedFilename)
 if _,err:=os.Lstat(path);err==nil{
  return errors.New("FI original native custody seed exists; never overwrite or rebase")
 }else if !errors.Is(err,os.ErrNotExist){return err}
 raw,err:=json.Marshal(seed)
 if err!=nil{return err}
 if len(raw)==0||len(raw)>nativeV2SeedMaxBytes{
  return errors.New("FI native v2 source seed exceeds sealed custody limit")
 }
 file,err:=os.CreateTemp(queueDir,".fi-native-v2-seed-*.tmp")
 if err!=nil{return err}
 defer os.Remove(file.Name())
 if err:=file.Chmod(0600);err!=nil{_ =file.Close();return err}
 if _,err:=file.Write(raw);err!=nil{_ =file.Close();return err}
 if err:=file.Sync();err!=nil{_ =file.Close();return err}
 if err:=file.Close();err!=nil{return err}
 // os.Rename on Windows cannot atomically replace an existing destination.
 // The exclusive queue owner is a separate, mandatory caller precondition.
 if err:=os.Rename(file.Name(),path);err!=nil{
  return fmt.Errorf("FI v2 immutable native custody seed publication: %w",err)
 }
 verified,err:=loadNativeV2SourceSeed(queueDir,group)
 if err!=nil{return err}
 if verified.WitnessSHA256!=seed.WitnessSHA256{
  return errors.New("FI v2 native seed readback changed")
 }
 return nil
}

// loadNativeV2SourceSeed never manufactures a fresh seed from today's NTFS
// state. Missing/edited/ambiguous historical native identity fails closed.
func loadNativeV2SourceSeed(queueDir string,group serviceUSNVolumeCapture)(nativeV2Seed,error){
 if !filepath.IsAbs(queueDir){return nativeV2Seed{},errors.New("FI original native seed path not absolute")}
 path:=filepath.Join(queueDir,nativeV2SeedFilename)
 info,err:=os.Lstat(path)
 if err!=nil{return nativeV2Seed{},err}
 if !info.Mode().IsRegular()||info.Size()==0||info.Size()>nativeV2SeedMaxBytes{
  return nativeV2Seed{},errors.New("FI original native v2 seed is nonregular or oversized")
 }
 raw,err:=os.ReadFile(path)
 if err!=nil{return nativeV2Seed{},err}
 decoder:=json.NewDecoder(bytes.NewReader(raw))
 decoder.DisallowUnknownFields()
 var seed nativeV2Seed
 if err:=decoder.Decode(&seed);err!=nil{return nativeV2Seed{},err}
 var trailing any
 if err:=decoder.Decode(&trailing);err!=io.EOF{
  return nativeV2Seed{},errors.New("FI native v2 source seed has trailing JSON")
 }
 if err:=verifyNativeV2SeedEnvelope(seed,group);err!=nil{return nativeV2Seed{},err}
 return seed,nil
}

// NOTE: the protected root ACL, NTFS File-ID and journal identity must be
// checked LIVE after this readback, not inferred from a past SHA-256 marker.
