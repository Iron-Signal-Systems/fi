// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import(
 "bytes"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "os"
 "path/filepath"
)

const boundedObservationSeedName="observation-seed-bounded.json"

// BoundedFreshSeedFile is an exact installer-owned initial file, not a
// runtime write request. The native installer can create and retain handles
// before sealing the role ACLs and write these bytes after the final native
// seed scan, without temporarily granting access to sealed producer trees.
type BoundedFreshSeedFile struct{
 Name string
 Bytes []byte
}
// BoundedFreshSeedFileNames reserves the exact initial files before ACL sealing.
func BoundedFreshSeedFileNames(governed bool)(source,observation []string){
 source=[]string{captureName,processedName,observationCursorName,custodyAnchorFile,boundedSourceSeedName}
 if governed{observation=[]string{observationCursorName,boundedObservationSeedName}}
 return source,observation
}

type BoundedFreshSeedPayloads struct{
 Source []BoundedFreshSeedFile
 Governed []BoundedFreshSeedFile
}
type boundedObservationSeed struct{
 Version string `json:"version"`
 Source Cursor `json:"source"`
 NativeWitnessSHA256 string `json:"native_witness_sha256"`
}

func boundedObservationSeedBytes(s BoundedSourceSeed)([]byte,error){
 if err:=ValidateBoundedSourceSeed(s);err!=nil{return nil,err}
 if len(s.MonitoredRoots)<2{return nil,ErrConflict}
 return json.Marshal(boundedObservationSeed{"fi-bounded-observation-seed/1",s.Source,s.WitnessSHA256})
}

// BuildBoundedFreshSeedPayloads keeps the original source and governed
// checkpoint on the SAME installer-selected journal boundary. The source
// marker is last in its list; the governed marker is last in its own list.
// No imaginary governed lane is created for a source-only volume.
func BuildBoundedFreshSeedPayloads(s BoundedSourceSeed)(BoundedFreshSeedPayloads,error){
 var out BoundedFreshSeedPayloads
 if err:=ValidateBoundedSourceSeed(s);err!=nil{return out,err}
 digest:=sha256.Sum256(s.InitialState)
 anchor:=CustodyAnchor{Version:custodyAnchorVersion,Source:s.Source,InitialState:s.InitialState,InitialStateSHA256:hex.EncodeToString(digest[:]),NativeWitnessSHA256:s.WitnessSHA256}
 raw,err:=json.Marshal(s)
 if err!=nil{return out,err}
 out.Source=[]BoundedFreshSeedFile{
  {captureName,mustJSON(s.Source)},
  {processedName,mustJSON(s.Source)},
  {observationCursorName,mustJSON(s.Source)},
  {custodyAnchorFile,mustJSON(anchor)},
  {boundedSourceSeedName,raw},
 }
 if len(s.MonitoredRoots)>1{
  raw,err:=boundedObservationSeedBytes(s)
  if err!=nil{return BoundedFreshSeedPayloads{},err}
  out.Governed=[]BoundedFreshSeedFile{{observationCursorName,mustJSON(s.Source)},{boundedObservationSeedName,raw}}
 }
 return out,nil
}

// VerifyBoundedObservationSeed verifies the immutable seed, not the
// advancing observation cursor. A runtime missing this original
// marker must not create a new one using the present journal head.
func VerifyBoundedObservationSeed(state string,s BoundedSourceSeed)error{
 if !filepath.IsAbs(state)||filepath.Base(state)!=s.Source.ScopeID{return ErrConflict}
 want,err:=boundedObservationSeedBytes(s)
 if err!=nil{return err}
 got,err:=readNativeProofFile(filepath.Join(state,boundedObservationSeedName),maxBoundedSourceSeedBytes)
 if err!=nil{return err}
 if !bytes.Equal(got,want){return ErrCorrupt}
 return nil
}

// VerifyBoundedFreshSeedPayloads is read-only and requires exact initial
// bytes, before any service starts. Existing or changed runtime evidence
// is not accepted as a successful fresh transaction. Native path/ACL
// admission remains the installer's separate responsibility.
func VerifyBoundedFreshSeedPayloads(source,state string,s BoundedSourceSeed)error{
 p,err:=BuildBoundedFreshSeedPayloads(s)
 if err!=nil{return err}
 if !filepath.IsAbs(source)||filepath.Base(source)!=s.Source.ScopeID{return ErrConflict}
 check:=func(dir string,files []BoundedFreshSeedFile)error{
  if !filepath.IsAbs(dir)||filepath.Base(dir)!=s.Source.ScopeID{return ErrConflict}
  info,err:=os.Lstat(dir)
  if err!=nil{return err}
  if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return ErrConflict}
  entries,err:=os.ReadDir(dir)
  if err!=nil{return err}
  if len(entries)!=len(files){return ErrConflict}
  for _,f:=range files{
   raw,err:=readNativeProofFile(filepath.Join(dir,f.Name),int64(len(f.Bytes)))
   if err!=nil||!bytes.Equal(raw,f.Bytes){return errors.Join(err,ErrCorrupt)}
  }
  return nil
 }
 if err:=check(source,p.Source);err!=nil{return err}
 if len(p.Governed)==0{
  if state!=""{return ErrConflict}
  return nil
 }
 if source==state{return ErrConflict}
 return check(state,p.Governed)
}
