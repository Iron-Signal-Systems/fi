// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package usncapture

import (
 "bytes"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "os"
 "path/filepath"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

const BoundedNativeSeedVersion="fi-native-source-seed/bounded-1"
const boundedSourceSeedName="native-source-seed-bounded.json"
const maxBoundedSourceSeedBytes=4<<20

// BoundedSourceSeed is the original immutable per-volume installation
// witness. The root hashes commit native FILE_ID, volume and ACL witnesses;
// the boundary hash commits the exact installed per-volume object inventory.
// Neither a current directory scan nor a current journal head replaces it.
type BoundedSourceSeed struct{
 Version string `json:"version"`
 Source Cursor `json:"source"`
 WorkingRoot records.NTFSObjectIdentity `json:"working_root"`
 WorkingRootSHA256 string `json:"working_root_sha256"`
 PoolRoot *records.NTFSObjectIdentity `json:"pool_root,omitempty"`
 PoolRootSHA256 string `json:"pool_root_sha256,omitempty"`
 InstalledBoundarySHA256 string `json:"installed_boundary_sha256"`
 InitialState json.RawMessage `json:"initial_state"`
 WitnessSHA256 string `json:"witness_sha256"`
}

func boundedSeedHash(s BoundedSourceSeed)(string,error){
 s.WitnessSHA256=""
 raw,err:=json.Marshal(s)
 if err!=nil{return "",err}
 if len(raw)==0||len(raw)>maxBoundedSourceSeedBytes-128{return "",ErrCorrupt}
 sum:=sha256.Sum256(raw)
 return hex.EncodeToString(sum[:]),nil
}

func validateBoundedSeedFields(s BoundedSourceSeed)error{
 if s.Version!=BoundedNativeSeedVersion||!validCaptureSHA256(s.WorkingRootSHA256)||!validCaptureSHA256(s.InstalledBoundarySHA256){return ErrCorrupt}
 if err:=validateCursor(s.Source);err!=nil{return err}
 scope,err:=VolumeCaptureScopeID(s.Source.VolumeIdentity)
 if err!=nil||scope!=s.Source.ScopeID{return errors.Join(err,ErrConflict)}
 if err:=records.ValidateNTFSObjectIdentity(s.WorkingRoot);err!=nil{return err}
 if len(s.InitialState)==0||len(s.InitialState)>maxBoundedSourceSeedBytes||!json.Valid(s.InitialState){return ErrCorrupt}
 var snap struct{
  Volume records.VolumeIdentity
  Root records.NTFSObjectIdentity
  AdditionalRoots []records.NTFSObjectIdentity
 }
 if err:=json.Unmarshal(s.InitialState,&snap);err!=nil{return err}
 if snap.Volume!=s.Source.VolumeIdentity||snap.Root!=s.WorkingRoot{return ErrConflict}
 inventory,err:=readNativeRootInventory(s.InitialState)
 if err!=nil{return err}
 if s.PoolRoot==nil{
  if s.PoolRootSHA256!=""||len(snap.AdditionalRoots)!=0||inventory!=(nativeRootInventory{}){return ErrConflict}
 }else{
  if !validCaptureSHA256(s.PoolRootSHA256)||s.PoolRootSHA256==s.WorkingRootSHA256||
   inventory.Volume!=s.Source.VolumeIdentity||inventory.Working!=s.WorkingRoot||inventory.Pool!=*s.PoolRoot{return ErrConflict}
 }
 return nil
}

// SealBoundedSourceSeed accepts only a prepared native inventory. It
// confers no write or exclusion authority by itself.
func SealBoundedSourceSeed(s BoundedSourceSeed)(BoundedSourceSeed,error){
 if s.WitnessSHA256!=""{return BoundedSourceSeed{},ErrConflict}
 s.Version=BoundedNativeSeedVersion
 if err:=validateBoundedSeedFields(s);err!=nil{return BoundedSourceSeed{},err}
 digest,err:=boundedSeedHash(s)
 if err!=nil{return BoundedSourceSeed{},err}
 s.WitnessSHA256=digest
 return s,nil
}

func ValidateBoundedSourceSeed(s BoundedSourceSeed)error{
 if err:=validateBoundedSeedFields(s);err!=nil{return err}
 digest,err:=boundedSeedHash(s)
 if err!=nil||digest!=s.WitnessSHA256{return errors.Join(err,ErrCorrupt)}
 return nil
}

func decodeBoundedSourceSeed(raw []byte)(BoundedSourceSeed,error){
 var s BoundedSourceSeed
 if len(raw)==0||len(raw)>maxBoundedSourceSeedBytes{return s,ErrCorrupt}
 d:=json.NewDecoder(bytes.NewReader(raw))
 d.DisallowUnknownFields()
 if err:=d.Decode(&s);err!=nil{return s,err}
 var extra any
 if d.Decode(&extra)!=io.EOF{return s,ErrCorrupt}
 canonical,err:=json.Marshal(s)
 if err!=nil||!bytes.Equal(canonical,raw){return s,errors.Join(err,ErrCorrupt)}
 return s,ValidateBoundedSourceSeed(s)
}

func ReadBoundedSourceSeed(dir string)(BoundedSourceSeed,error){
 if !filepath.IsAbs(dir){return BoundedSourceSeed{},ErrConflict}
 raw,err:=readNativeProofFile(filepath.Join(dir,boundedSourceSeedName),maxBoundedSourceSeedBytes)
 if err!=nil{return BoundedSourceSeed{},err}
 return decodeBoundedSourceSeed(raw)
}

// InitializeBoundedSource is an installer-only fresh operation, with all
// writers stopped and the exact source queue absent. Initial bytes are
// measured by the authority's subsequent startup inventory. A partial
// failure is preserved and must never be repaired by reinitializing at
// a newer journal head. The final seed marker is published LAST.
func InitializeBoundedSource(dir string,s BoundedSourceSeed,maxPendingBytes uint64)error{
 if err:=ValidateBoundedSourceSeed(s);err!=nil{return err}
 if maxPendingBytes==0||!filepath.IsAbs(dir)||filepath.Base(dir)!=s.Source.ScopeID{return ErrConflict}
 if _,err:=os.Lstat(dir);!errors.Is(err,os.ErrNotExist){return errors.Join(err,ErrConflict)}
 if err:=Initialize(dir,s.Source);err!=nil{return err}
 if err:=InitializeObservationCursor(dir,s.Source);err!=nil{return err}
 if err:=InitializeCustodyAnchor(dir,s.Source,s.InitialState,s.WitnessSHA256);err!=nil{return err}
 store,err:=Open(dir,maxPendingBytes)
 if err!=nil{return err}
 observed,err:=OpenObservationLedger(store)
 if err!=nil{return err}
 if store.CaptureCursor()!=s.Source||store.ProcessingCursor()!=s.Source||observed.Cursor()!=s.Source{return ErrConflict}
 state,witness,err:=store.RecoverCustodySnapshot()
 if err!=nil||witness!=s.WitnessSHA256||!bytes.Equal(state,s.InitialState){return errors.Join(err,ErrConflict)}
 raw,err:=json.Marshal(s)
 if err!=nil{return err}
 path:=filepath.Join(dir,boundedSourceSeedName)
 if _,err:=os.Lstat(path);!errors.Is(err,os.ErrNotExist){return errors.Join(err,ErrConflict)}
 if err:=atomicWrite(path,raw);err!=nil{return err}
 got,err:=ReadBoundedSourceSeed(dir)
 if err!=nil||got.WitnessSHA256!=s.WitnessSHA256{return errors.Join(err,ErrCorrupt)}
 return nil
}
