// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package usncapture

import (
 "bytes"
 "encoding/json"
 "errors"
 "io"
 "os"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
)

const BoundedSenderProofName="bounded-native-source-attestation.json"
const boundedSenderProofVersion="fi-bounded-source-attestation/1"
const maxBoundedSenderProofBytes=10<<20

type boundedSenderProof struct{
 Version string `json:"version"`
 Seed BoundedSourceSeed `json:"seed"`
 Anchor CustodyAnchor `json:"anchor"`
}

func verifyBoundedSenderProof(raw []byte,guid,workingHash,poolHash string)(boundedSenderProof,error){
 var p boundedSenderProof
 if len(raw)==0||len(raw)>maxBoundedSenderProofBytes||guid==""||!validCaptureSHA256(workingHash)||poolHash!=""&&!validCaptureSHA256(poolHash){return p,ErrCorrupt}
 d:=json.NewDecoder(bytes.NewReader(raw));d.DisallowUnknownFields()
 if err:=d.Decode(&p);err!=nil{return p,err}
 var tail any
 if d.Decode(&tail)!=io.EOF||p.Version!=boundedSenderProofVersion{return p,ErrCorrupt}
 canonical,err:=json.Marshal(p)
 if err!=nil||!bytes.Equal(canonical,raw){return p,errors.Join(err,ErrCorrupt)}
 if err:=ValidateBoundedSourceSeed(p.Seed);err!=nil{return p,err}
 if !strings.EqualFold(p.Seed.Source.VolumeIdentity.VolumeGUID,guid)||p.Seed.WorkingRootSHA256!=workingHash||p.Seed.PoolRootSHA256!=poolHash{return p,ErrConflict}
 anchorRaw,err:=json.Marshal(p.Anchor)
 if err!=nil{return p,err}
 anchor,err:=decodeCustodyAnchor(anchorRaw)
 if err!=nil{return p,err}
 if anchor.Source!=p.Seed.Source||anchor.NativeWitnessSHA256!=p.Seed.WitnessSHA256||!bytes.Equal(anchor.InitialState,p.Seed.InitialState){return p,ErrConflict}
 return p,nil
}

// VerifyBoundedSenderReady consumes only the release-side proof. It
// never opens private raw queues or accepts an old single-anchor proof.
// poolHash is empty ONLY when the pool is not on this native volume.
func VerifyBoundedSenderReady(path,guid,workingHash,poolHash string)error{
 if !filepath.IsAbs(path)||filepath.Base(path)!=BoundedSenderProofName{return ErrConflict}
 raw,err:=readNativeProofFile(path,maxBoundedSenderProofBytes)
 if err!=nil{return err}
 _,err=verifyBoundedSenderProof(raw,guid,workingHash,poolHash)
 return err
}

// PublishBoundedSenderProof requires native runtime admission and
// exclusive USN source ownership from its caller. Existing proofs must
// match the actual original marker, not just the current ACL hashes.
// The new release-side allocation is charged before any mutation.
func PublishBoundedSenderProof(path string,store *Store,guid,workingHash,poolHash string,a capturecapacity.Authority)error{
 if store==nil||!a.Valid()||!filepath.IsAbs(path)||filepath.Base(path)!=BoundedSenderProofName{return ErrConflict}
 seed,err:=ReadBoundedSourceSeed(store.dir)
 if err!=nil{return err}
 anchor,err:=loadCustodyAnchor(store.dir)
 if err!=nil{return err}
 _,witness,err:=store.RecoverCustodySnapshot()
 if err!=nil||witness!=seed.WitnessSHA256{return errors.Join(err,ErrConflict)}
 p:=boundedSenderProof{Version:boundedSenderProofVersion,Seed:seed,Anchor:anchor}
 raw,err:=json.Marshal(p)
 if err!=nil{return err}
 if _,err:=verifyBoundedSenderProof(raw,guid,workingHash,poolHash);err!=nil{return err}
 if prior,err:=readNativeProofFile(path,maxBoundedSenderProofBytes);err==nil{
  if !bytes.Equal(prior,raw){return ErrConflict}
  return nil
 }else if !errors.Is(err,os.ErrNotExist){return err}
 if err:=writeAccountedUSNMetadata(path,raw,&a);err!=nil{return err}
 return VerifyBoundedSenderReady(path,guid,workingHash,poolHash)
}
