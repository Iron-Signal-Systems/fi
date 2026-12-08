// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package usn

import(
 "path/filepath"
 "strconv"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

// verifySpilloverSeedAncestry binds each protected installed partition
// and its parent to the original native directory edges. A partition
// for C: writing on G: is excluded only on the actual G: volume.
// Never infer ancestry from a path string or rescan a historical seed.
func verifySpilloverSeedAncestry(r BoundedFreshSeedRoute,plan []ficustody.BoundedInstallObject,objects []ficustody.IndependentObjectWitness,snapshot ficustody.Snapshot)error{
 if len(plan)!=len(objects)||snapshot.Volume!=r.Source.VolumeIdentity{return ficustody.ErrReclamationProof}
 var pool ficustody.BoundedRootSpec
 for _,spec:=range r.CustodyRoots{if spec.Role==ficustody.BoundedSenderPool{pool=spec}}
 if pool.Path==""{
  for _,item:=range plan{if item.Root.Role==ficustody.BoundedSenderPool&&item.Root.Drive==r.Drive{return ficustody.ErrReclamationProof}}
  return nil
 }
 if pool.Drive!=r.Drive||len(snapshot.AdditionalRoots)!=1{return ficustody.ErrReclamationProof}
 // NTFS file index contains the 48-bit reference and 16-bit sequence.
 index:=func(id records.NTFSObjectIdentity)(uint64,error){
  if err:=records.ValidateNTFSObjectIdentity(id);err!=nil{return 0,err}
  ref,err:=strconv.ParseUint(id.FileReferenceNumber,10,48);if err!=nil{return 0,err}
  seq,err:=strconv.ParseUint(id.SequenceNumber,10,16);if err!=nil{return 0,err}
  return ref|seq<<48,nil
 }
 poolIndex,err:=index(snapshot.AdditionalRoots[0]);if err!=nil{return err}
 edges:=map[uint64]uint64{}
 for _,edge:=range snapshot.Directories{
  child,err:=index(edge.Directory);if err!=nil{return err}
  parent,err:=index(edge.Parent);if err!=nil{return err}
  if _,exists:=edges[child];exists{return ficustody.ErrReclamationProof}
  edges[child]=parent
 }
 tainted:=map[uint64]bool{}
 for _,id:=range snapshot.Tainted{n,err:=index(id);if err!=nil{return err};tainted[n]=true}
 parentPath:=filepath.Join(pool.Path,ficustody.SpilloverDirectoryName)
 // The full installer plan now includes nested spool, state, frozen
 // and archive directories, plus an actual publication lock file.
 // Bind each directory edge; files are native-verified by the installer
 // and included in its boundary digest, not directory ancestry edges.
 byPath:=map[string]uint64{}
 seen:=map[uint64]bool{}
 var parent uint64
 partitions:=0
 for i,item:=range plan{
  if item.Root!=pool{continue}
  path:=item.Object.Path
  key:=strings.ToLower(path)
  n:=objects[i].FileIndex
  if n==0||seen[n]||byPath[key]!=0||tainted[n]{return ficustody.ErrReclamationProof}
  seen[n]=true
  if strings.EqualFold(path,pool.Path){
   if n!=poolIndex||!item.Object.Directory{return ficustody.ErrReclamationProof}
   byPath[key]=n
   continue
  }
  rel,err:=filepath.Rel(parentPath,path)
  if err!=nil||!filepath.IsLocal(rel){return ficustody.ErrReclamationProof}
  ancestor:=byPath[strings.ToLower(filepath.Dir(path))]
  if ancestor==0{return ficustody.ErrReclamationProof}
  if !item.Object.Directory{
   if item.Object.LeafRole!=ficustody.ACLPublicationLock||filepath.Base(path)!="spool-publish-boundary.lock"||filepath.Base(filepath.Dir(path))!="state"||edges[n]!=0{return ficustody.ErrReclamationProof}
   continue
  }
  if edges[n]!=ancestor{return ficustody.ErrReclamationProof}
  if rel=="."{
   if parent!=0||ancestor!=poolIndex{return ficustody.ErrReclamationProof}
   parent=n
  }else if strings.EqualFold(filepath.Dir(path),parentPath){
   if parent==0||ancestor!=parent{return ficustody.ErrReclamationProof}
   partitions++
  }
  byPath[key]=n
 }
 if parent==0||partitions==0{return ficustody.ErrReclamationProof}
 return nil
}
