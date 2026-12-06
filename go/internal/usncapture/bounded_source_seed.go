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
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
)

const BoundedNativeSeedVersion="fi-native-source-seed/bounded-1"
const boundedSourceSeedName="native-source-seed-bounded.json"
const maxBoundedSourceSeedBytes=4<<20

// BoundedSourceSeed is the original immutable per-volume installation
// witness. The root hashes commit native FILE_ID, volume and ACL witnesses;
// the boundary hash commits the exact installed per-volume object inventory.
// Neither a current directory scan nor a current journal head replaces it.
// BoundedMonitoredRoot records the original physical or governed
// namespace. ScopeID and path are not substitutes for native identity.
type BoundedMonitoredRoot struct{
 Path string `json:"path"`
 ScopeID string `json:"scope_id"`
 Identity records.NTFSObjectIdentity `json:"identity"`
}
type BoundedSourceSeed struct{
 Version string `json:"version"`
 Source Cursor `json:"source"`
 WorkingRoot records.NTFSObjectIdentity `json:"working_root"`
 WorkingRootSHA256 string `json:"working_root_sha256"`
 PoolRoot *records.NTFSObjectIdentity `json:"pool_root,omitempty"`
 PoolRootSHA256 string `json:"pool_root_sha256,omitempty"`
 InstalledBoundarySHA256 string `json:"installed_boundary_sha256"`
 // Commitment to installer-readback retained directory identities. Not
 // authority to omit additional events under the legacy receipt contract.
 RetainedInventorySHA256 string `json:"retained_inventory_sha256,omitempty"`
 // Exact immutable expanded native identities are inside InitialState.
 ConfiguredRootInventorySHA256 string `json:"configured_root_inventory_sha256,omitempty"`
 // Native ACL witness for the separately protected helper boundary.
 PrivilegedAuditWitnessSHA256 string `json:"privileged_audit_witness_sha256,omitempty"`
 PrivilegedAuditWriterSID string `json:"privileged_audit_writer_sid,omitempty"`
 MonitoredRoots []BoundedMonitoredRoot `json:"monitored_roots"`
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
 if s.RetainedInventorySHA256!=""&&!validCaptureSHA256(s.RetainedInventorySHA256){return ErrCorrupt}
 if s.ConfiguredRootInventorySHA256!=""&&!validCaptureSHA256(s.ConfiguredRootInventorySHA256){return ErrCorrupt}
 if (s.PrivilegedAuditWitnessSHA256=="")!=(s.PrivilegedAuditWriterSID==""){return ErrCorrupt}
 if s.PrivilegedAuditWitnessSHA256!=""&&(!validCaptureSHA256(s.PrivilegedAuditWitnessSHA256)||s.ConfiguredRootInventorySHA256==""||!strings.HasPrefix(s.PrivilegedAuditWriterSID,"S-1-5-21-")){return ErrCorrupt}
 if err:=validateCursor(s.Source);err!=nil{return err}
 scope,err:=VolumeCaptureScopeID(s.Source.VolumeIdentity)
 if err!=nil||scope!=s.Source.ScopeID{return errors.Join(err,ErrConflict)}
 if err:=records.ValidateNTFSObjectIdentity(s.WorkingRoot);err!=nil{return err}
 if len(s.MonitoredRoots)<1||len(s.MonitoredRoots)>4096||s.MonitoredRoots[0].ScopeID!=s.Source.ScopeID{return ErrConflict}
 paths,scopes,ids:=map[string]bool{},map[string]bool{},map[records.NTFSObjectIdentity]bool{}
 for _,root:=range s.MonitoredRoots{
  key:=strings.ToLower(root.Path)
  if key==""||len(root.Path)>32767||strings.TrimSpace(root.Path)!=root.Path||root.ScopeID==""||paths[key]||scopes[root.ScopeID]||ids[root.Identity]||root.Identity==s.WorkingRoot||s.PoolRoot!=nil&&root.Identity==*s.PoolRoot{return ErrConflict}
  if err:=records.ValidateNTFSObjectIdentity(root.Identity);err!=nil{return err}
  paths[key],scopes[root.ScopeID],ids[root.Identity]=true,true,true
 }
 if len(s.InitialState)==0||len(s.InitialState)>maxBoundedSourceSeedBytes||!json.Valid(s.InitialState){return ErrCorrupt}
 var snap struct{
  Volume records.VolumeIdentity
  Root records.NTFSObjectIdentity
  AdditionalRoots []records.NTFSObjectIdentity
  ConfiguredRoots []records.USNAdditionalExclusionRoot
 }
 if err:=json.Unmarshal(s.InitialState,&snap);err!=nil{return err}
 if snap.Volume!=s.Source.VolumeIdentity||snap.Root!=s.WorkingRoot{return ErrConflict}
 inventory,err:=readNativeRootInventory(s.InitialState)
 if err!=nil{return err}
 if inventory.ConfiguredRootInventorySHA256!=s.ConfiguredRootInventorySHA256{return ErrConflict}
 for _,root:=range snap.ConfiguredRoots{if ids[root.Identity]{return ErrConflict}}
 if s.PoolRoot==nil{
  if s.PoolRootSHA256!=""||len(snap.AdditionalRoots)!=0||inventory.Pool!=(records.NTFSObjectIdentity{}){return ErrConflict}
  if s.ConfiguredRootInventorySHA256==""&&inventory!=(nativeRootInventory{}){return ErrConflict}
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


// OpenBoundedAccounted requires a complete original seed before any
// cursor repair. The caller has already checked live native identities
// and owns the per-volume queue for the lifetime of the returned Store.
func OpenBoundedAccounted(dir string,expected BoundedSourceSeed,maxPendingBytes uint64,a capturecapacity.Authority)(*Store,error){
 return OpenBoundedAccountedAtRetirement(dir,expected,maxPendingBytes,a,nil)
}
// The caller must hold native source ownership and authenticate the
// authority-only record. Never infer retirement from missing raw files.
func OpenBoundedAccountedAtRetirement(dir string,expected BoundedSourceSeed,maxPendingBytes uint64,a capturecapacity.Authority,retired *BoundedRetirementRecord)(*Store,error){
 if !a.Valid(){return nil,capturecapacity.ErrAuthority}
 if err:=ValidateBoundedSourceSeed(expected);err!=nil{return nil,err}
 actual,err:=ReadBoundedSourceSeed(dir)
 if err!=nil||actual.WitnessSHA256!=expected.WitnessSHA256{return nil,errors.Join(err,ErrConflict)}
 s,err:=openStoreWithRetirement(dir,maxPendingBytes,&a,retired)
 if err!=nil{return nil,err}
 if s.boundedOriginal==nil||s.boundedOriginal.WitnessSHA256!=expected.WitnessSHA256{return nil,ErrConflict}
 return s,nil
}

// verifyBoundedOriginal compares the original marker to the historical
// anchor and both cursor identities. It never reconstructs the seed.
func(s *Store)verifyBoundedOriginal()error{
 if s.boundedOriginal==nil{return ErrConflict}
 seed:=*s.boundedOriginal
 anchor,err:=loadCustodyAnchor(s.dir)
 if err!=nil{return err}
 if anchor.Source!=seed.Source||anchor.NativeWitnessSHA256!=seed.WitnessSHA256||!bytes.Equal(anchor.InitialState,seed.InitialState)||
  !sameIdentity(seed.Source,s.capture)||!sameIdentity(seed.Source,s.processed)||
  !cursorAtOrBefore(seed.Source.NextUSN,s.processed.NextUSN)||!cursorAtOrBefore(seed.Source.NextUSN,s.capture.NextUSN){return ErrConflict}
 return nil
}

// RecoverBoundedSource verifies the caller's native-admitted immutable
// seed against the queue before exposing historical ancestry.
func(s *Store)RecoverBoundedSource(expected BoundedSourceSeed)(json.RawMessage,string,error){
 if s==nil||s.boundedOriginal==nil{return nil,"",ErrConflict}
 if err:=ValidateBoundedSourceSeed(expected);err!=nil{return nil,"",err}
 if expected.WitnessSHA256!=s.boundedOriginal.WitnessSHA256{return nil,"",ErrConflict}
 return s.RecoverCustodySnapshot()
}


// TakeBoundedStartupSnapshot transfers the exact ancestry already verified
// by OpenBoundedAccountedAtRetirement. Only the startup owner, before
// starting capture/processing workers and while holding the native cleanup
// read guard, may use this handoff. It is not a general revalidation API.
// A changed source, a second consumer or live capture fails closed.
func(s *Store)TakeBoundedStartupSnapshot(expected BoundedSourceSeed)(json.RawMessage,string,Cursor,error){
 if s==nil{return nil,"",Cursor{},ErrConflict}
 if err:=ValidateBoundedSourceSeed(expected);err!=nil{return nil,"",Cursor{},err}
 s.mu.Lock()
 defer s.mu.Unlock()
 if s.boundedOriginal==nil||s.capacity==nil||s.capacityFailed||!s.nativeChainReady||
  expected.WitnessSHA256!=s.boundedOriginal.WitnessSHA256||expected.WitnessSHA256!=s.nativeWitnessSHA256||
  len(s.startupNativeSnapshot)==0||s.startupNativeCursor!=s.capture{
  return nil,"",Cursor{},ErrConflict
 }
 state,cursor:=s.startupNativeSnapshot,s.startupNativeCursor
 s.startupNativeSnapshot=nil
 s.startupNativeCursor=Cursor{}
 return state,s.nativeWitnessSHA256,cursor,nil
}
