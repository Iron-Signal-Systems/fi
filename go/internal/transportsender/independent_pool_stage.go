// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package transportsender

import (
 "context"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

var ErrIndependentPoolCapacity=errors.New("FI compressed sender pool reservation insufficient")

// StageIndependentPoolGeneration is the compressed custody preparation
// boundary for a future decoupled sender. The caller must own the admitted
// claim and a sender-private, native-verified pool root, and reserve the
// stated bytes against the shared pool before calling. The final directory
// contains ONLY the signed metadata and encoded payload. Cross-volume
// preparation is a verified copy followed by a write-through rename on the
// destination volume. It does not authorize source retirement or delivery;
// the next transaction must durably bind this object to the claim first.
func StageIndependentPoolGeneration(ctx context.Context,claimRoot,pool,sourceID string,reservedBytes uint64)(TransportGeneration,error){
 var zero TransportGeneration
 if ctx==nil||sourceID==""||reservedBytes==0{return zero,errors.New("FI pool stage requires context, source and reservation")}
 if err:=ctx.Err();err!=nil{return zero,err}
 if err:=verifyIndependentPoolRoots(claimRoot,pool);err!=nil{return zero,err}
 dir:=independentClaimDir(claimRoot)
 c,err:=loadIndependentClaimIntent(dir)
 if err!=nil{return zero,err}
 if c.SourceID!=sourceID{return zero,errors.New("FI pool claim source mismatch")}
 src,err:=transportgeneration.LoadSealedGeneration(filepath.Join(dir,"sealed","generation-"+c.GenerationID))
 if err!=nil{return zero,err}
 if err:=verifyIndependentSealedMembership(ctx,c,src);err!=nil{return zero,err}
 transfer,err:=transportgeneration.WritePublishedGeneration(io.Discard,src)
 if err!=nil{return zero,err}
 names:=[]string{transportgeneration.SignedGenerationMetadataName,transportgeneration.SealedGenerationPayloadName}
 var needed uint64
 sizes:=map[string]int64{}
 for _,name:=range names{
  info,err:=os.Lstat(filepath.Join(src.DirectoryPath,name))
  if err!=nil{return zero,err}
  if !info.Mode().IsRegular()||info.Size()<=0{return zero,errors.New("FI pool source artifact is not a regular bounded file")}
  n:=uint64(info.Size())
  if n>reservedBytes-needed{return zero,ErrIndependentPoolCapacity}
  needed+=n
  sizes[name]=info.Size()
 }
 final:=filepath.Join(pool,"generation-"+c.GenerationID)
 verify:=func(path string)(TransportGeneration,error){
  p,err:=transportgeneration.LoadSealedGeneration(path)
  if err!=nil{return zero,err}
  actual,err:=transportgeneration.WritePublishedGeneration(io.Discard,p)
  if err!=nil{return zero,err}
  if actual!=transfer{return zero,errors.New("FI pool object differs from exact signed claim transfer")}
  return TransportGeneration{GenerationID:c.GenerationID,GenerationDir:p.DirectoryPath,Published:p},nil
 }
 if _,err:=os.Lstat(final);err==nil{return verify(final)}else if !errors.Is(err,os.ErrNotExist){return zero,err}
 provisional,err:=os.MkdirTemp(pool,".pool-stage-"+c.GenerationID+"-")
 if err!=nil{return zero,err}
 defer os.RemoveAll(provisional)
 temp:=filepath.Join(provisional,"generation-"+c.GenerationID)
 if err:=os.Mkdir(temp,0700);err!=nil{return zero,err}
 for _,name:=range names{
  _,n,err:=copyIndependentSnapshotFile(ctx,filepath.Join(src.DirectoryPath,name),filepath.Join(temp,name),sizes[name])
  if err!=nil{return zero,err}
  if n!=sizes[name]{return zero,fmt.Errorf("FI pool copy length differs for %s",name)}
 }
 if _,err:=verify(temp);err!=nil{return zero,err}
 if err:=ctx.Err();err!=nil{return zero,err}
 if err:=publishGenerationDirectory(temp,final);err!=nil{return zero,err}
 return verify(final)
}


// Pool placement may cross a native volume boundary. The caller still must
// admit both exact native roots and their complete ancestry, reject aliases
// and reparse traversal, and establish sender-only pool permissions. Unlike
// a claim root, a pool destination does not require same-volume retirement.
func verifyIndependentPoolRoots(local,pool string)error{
 if !filepath.IsAbs(local)||!filepath.IsAbs(pool){return errors.New("FI pool requires absolute roots")}
 if strings.EqualFold(filepath.VolumeName(local),filepath.VolumeName(pool)){
  if err:=verifyIndependentClaimRoots(local,pool);err==nil{return nil}
  // The only permitted overlap is the installed producer spillover
  // namespace. Native callers must still independently admit its ACLs
  // and identities; this structural guard is not native authorization.
  return verifySpilloverPoolLeaf(local,pool)
 }
 a,err:=os.Lstat(local)
 if err!=nil{return err}
 b,err:=os.Lstat(pool)
 if err!=nil{return err}
 if !a.IsDir()||!b.IsDir()||a.Mode()&os.ModeSymlink!=0||b.Mode()&os.ModeSymlink!=0||os.SameFile(a,b){
  return errors.New("FI pool roots must be distinct established directories")
 }
 return nil
}

// A pool's transport objects and a producer's spilled originals are
// disjoint namespaces. Permit precisely the two reviewed leaf names
// beneath an installed drive/producer partition, not arbitrary children.
func verifySpilloverPoolLeaf(local,pool string)error{
 rel,err:=filepath.Rel(pool,local)
 if err!=nil||!filepath.IsLocal(rel){return errors.New("FI pool roots overlap or are not admitted spillover leaves")}
 parts:=strings.Split(rel,string(filepath.Separator))
 if len(parts)!=3||parts[0]!=".fi-spillover"||len(parts[1])<3||parts[1][0]<'a'||parts[1][0]>'z'||parts[1][1]!='-'||
  (parts[2]!="spool"&&parts[2]!="generation-raw"){return errors.New("FI invalid pool spillover leaf")}
 switch parts[1][2:]{
 case "collector","governed-collector","governed-observation","usn","security":
 default:return errors.New("FI invalid pool spillover producer")
 }
 path:=pool
 var seen []os.FileInfo
 for _,part:=range append([]string{""},parts...){
  path=filepath.Join(path,part)
  info,err:=os.Lstat(path)
  if err!=nil{return err}
  if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return errors.New("FI spillover path is not a real directory")}
  for _,prior:=range seen{if os.SameFile(info,prior){return errors.New("FI spillover path aliases an ancestor")}}
  seen=append(seen,info)
 }
 return nil
}
