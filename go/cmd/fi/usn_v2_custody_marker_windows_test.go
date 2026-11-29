// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import(
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "os"
 "path/filepath"
 "reflect"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

func exampleNativeV2Marker(t *testing.T)(nativeV2Seed,serviceUSNVolumeCapture){
 t.Helper()
 volume:=records.VolumeIdentity{
  MethodVersion:"ntfs-volume/1",
  VolumeGUID:`\\?\Volume{11111111-2222-3333-4444-555555555555}\`,
  VolumeSerial:"3",
 }
 scope,err:=usncapture.VolumeCaptureScopeID(volume)
 if err!=nil{t.Fatal(err)}
 seed:=nativeV2Seed{
  Version:"fi-native-v2-source-seed/1",
  CaptureScopeID:scope,JournalID:"20",NextUSN:"100",
  VolumeIdentity:volume,
  NativeDirectorySnapshot:ficustody.Snapshot{
   Volume:volume,Root:deferredWindowsIdentity("5"),
   Directories:[]ficustody.DirectoryEdge{{
    Directory:deferredWindowsIdentity("10"),
    Parent:deferredWindowsIdentity("5"),
   }},
  },
  ProtectedDACLHashes:[]string{
   strings.Repeat("a",64),strings.Repeat("b",64),
   strings.Repeat("c",64),strings.Repeat("d",64),strings.Repeat("e",64),
  },
 }
 raw,err:=json.Marshal(seed)
 if err!=nil{t.Fatal(err)}
 sum:=sha256.Sum256(raw)
 seed.WitnessSHA256=hex.EncodeToString(sum[:])
 group:=serviceUSNVolumeCapture{
  CaptureScopeID:scope,JournalID:"20",VolumeIdentity:volume,
  RepresentativeRoot:`C:\`,
 }
 return seed,group
}

func TestNativeV2MarkerRequiresExactOriginalDurableSourceAndNeverOverwrites(t *testing.T){
 seed,group:=exampleNativeV2Marker(t)
 dir:=filepath.Join(t.TempDir(),"queue")
 cursor:=usncapture.Cursor{
  Version:usncapture.SchemaVersion,ScopeID:group.CaptureScopeID,
  VolumeIdentity:group.VolumeIdentity,
  JournalID:group.JournalID,NextUSN:seed.NextUSN,
 }
 if err:=usncapture.Initialize(dir,cursor);err!=nil{t.Fatal(err)}
 if err:=usncapture.InitializeObservationCursor(dir,cursor);err!=nil{t.Fatal(err)}
 if err:=persistNativeV2SourceSeed(dir,group,seed);err==nil{
  t.Fatal("FI native v2 marker accepted no committed classifier ancestry")
 }
 state,err:=json.Marshal(seed.NativeDirectorySnapshot)
 if err!=nil{t.Fatal(err)}
 if err:=usncapture.InitializeCustodyAnchor(dir,cursor,state,seed.WitnessSHA256);err!=nil{t.Fatal(err)}
 if err:=persistNativeV2SourceSeed(dir,group,seed);err!=nil{t.Fatal(err)}
 got,err:=loadNativeV2SourceSeed(dir,group)
 if err!=nil||!reflect.DeepEqual(got,seed){
  t.Fatalf("protected native seed marker changed on durable readback: %+v %v",got,err)
 }
 if err:=persistNativeV2SourceSeed(dir,group,seed);err==nil{
  t.Fatal("native seed marker could be silently rebased")
 }
 path:=filepath.Join(dir,nativeV2SeedFilename)
 raw,err:=os.ReadFile(path)
 if err!=nil{t.Fatal(err)}
 var tampered nativeV2Seed
 if err:=json.Unmarshal(raw,&tampered);err!=nil{t.Fatal(err)}
 tampered.ProtectedDACLHashes[0]=strings.Repeat("f",64)
 modified,err:=json.Marshal(tampered)
 if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(path,modified,0600);err!=nil{t.Fatal(err)}
 if _,err:=loadNativeV2SourceSeed(dir,group);err==nil{
  t.Fatal("tampered historical native protected ACL witness accepted")
 }
}
