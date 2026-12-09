// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package transportsender

import (
 "context"
 "errors"
 "fmt"
 "os"
 "path/filepath"

 "github.com/Iron-Signal-Systems/fi/go/internal/generationsealer"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

// Direct sealing uses the immutable, released membership in the durable
// intent. It never enumerates unrelated live spool files or writes raw
// snapshots. All compressed provisional bytes reside in the sender pool.
// Native role/ACL admission and a pool reservation are caller obligations.
func SealIndependentClaimDirect(ctx context.Context,source,claimRoot,pool string,cfg GenerationSealConfig)(TransportGeneration,error){
 var zero TransportGeneration
 if ctx==nil||cfg.MaxCanonicalBytes==0||cfg.MaxEncodedBytes==0{return zero,errors.New("FI direct sealing requires bounded limits")}
 if err:=verifyIndependentClaimRoots(source,claimRoot);err!=nil{return zero,err}
 for _,local:=range []string{source,claimRoot}{if err:=verifyIndependentPoolRoots(local,pool);err!=nil{return zero,err}}
 dir:=independentClaimDir(claimRoot)
 c,err:=loadIndependentClaimIntent(dir)
 if err!=nil{return zero,err}
 if err:=rejectNativeActiveInventory(dir);err!=nil{return zero,err}
 if !c.DirectPool||c.SourceID!=cfg.SourceID{return zero,errors.New("FI direct pool mode or source mismatch")}
 if err:=verifyIndependentClaimSource(c,source);err!=nil{return zero,err}
 for _,name:=range []string{"snapshot","sealed","retired-source",poolHandoffName,poolSourceRetiredName}{
  if _,err:=os.Lstat(filepath.Join(dir,name));!errors.Is(err,os.ErrNotExist){return zero,errors.New("FI direct seal requires intact untransferred originals")}
 }
 artifacts:=map[string]generationsealer.ArtifactExpectation{}
 for _,a:=range poolClaimArtifacts(c){artifacts[a.name]=generationsealer.ArtifactExpectation{SHA256:a.digest,Bytes:a.bytes}}
 final:=filepath.Join(pool,"generation-"+c.GenerationID)
 if _,err:=os.Lstat(final);!errors.Is(err,os.ErrNotExist){return zero,errors.New("FI direct pool destination already exists or is unproven")}
 provisional,err:=os.MkdirTemp(pool,".pool-stage-"+c.GenerationID+"-")
 if err!=nil{return zero,err}
 // This private directory was created by this invocation. Failed
 // provisional bytes remain accounted if removal fails; no earlier
 // attempt is ever removed by a new invocation.
 defer os.RemoveAll(provisional)
 published,err:=transportgeneration.CreateSealedGeneration(ctx,transportgeneration.CreateConfig{
  FrozenDir:source,Artifacts:artifacts,GenerationID:c.GenerationID,SourceID:c.SourceID,SealedRoot:provisional,
  BatchSigner:cfg.BatchSigner,BatchSigningCertificate:cfg.BatchSigningCertificate,
  MaxCanonicalBytes:cfg.MaxCanonicalBytes,MaxEncodedBytes:cfg.MaxEncodedBytes,
 })
 if err!=nil{return zero,err}
 if err:=verifyIndependentSealedMembership(ctx,c,published);err!=nil{return zero,err}
 if err:=publishGenerationDirectory(published.DirectoryPath,final);err!=nil{return zero,err}
 p,err:=transportgeneration.LoadSealedGeneration(final)
 if err!=nil{return zero,err}
 return TransportGeneration{GenerationID:c.GenerationID,GenerationDir:p.DirectoryPath,Published:p},nil
}

// Reserve a conservative claim-specific canonical/encoded ceiling, not
// the configured maximum generation size for a tiny generation. Bound
// actual output before bytes reach disk; settle all surviving growth.
func directPoolClaimCeiling(source string,c IndependentClaim,maximum uint64)(uint64,error){
 if err:=c.validate();err!=nil{return 0,err}
 var bound uint64=64
 for _,a:=range poolClaimArtifacts(c){
  i,err:=os.Lstat(filepath.Join(source,a.name))
  if err!=nil{return 0,err}
  if !i.Mode().IsRegular()||i.Size()<=0||a.bytes!=0&&uint64(i.Size())!=a.bytes||a.bytes==0&&i.Size()>1<<20{return 0,errors.New("FI direct pool claim artifact size differs")}
  n,err:=partitionArtifactBound(a.name,uint64(i.Size()))
  if err!=nil||n>^uint64(0)-bound{return 0,errors.Join(err,errors.New("FI direct pool bound overflow"))}
  bound+=n
 }
 // The existing partition contract reserves expansion/framing margin.
 // The sealer still enforces the absolute output ceiling independently.
 if bound>maximum{return 0,errors.New("FI direct pool claim exceeds generation bound")}
 extra:=bound/32+4096
 if extra>maximum-bound{return maximum,nil}
 return bound+extra,nil
}

func stageDirectAccountedPoolGeneration(ctx context.Context,c IndependentPoolSchedule,lane IndependentPoolLane,claim IndependentClaim)error{
 a:=c.Accounting
 if err:=a.validate();err!=nil{return err}
 if !claim.DirectPool||c.SealDirect==nil{return errors.New("FI direct pool sealer not authorized")}
 return stageDirectAccountedGeneration(ctx,c.Pool,lane.Spool,claim,c.MaxGenerationBytes,a.Reserve,a.Poison,func(ctx context.Context,limit uint64)(TransportGeneration,error){return c.SealDirect(ctx,lane,limit)})
}

// Shared by separately admitted direct sealing routes. This helper grants
// neither delivery nor reclamation rights and requires no fake credit hook.
func stageDirectAccountedGeneration(ctx context.Context,pool,source string,claim IndependentClaim,maximum uint64,reserve func(uint64)(func(uint64)error,error),poison func()error,seal func(context.Context,uint64)(TransportGeneration,error))error{
 if ctx==nil||reserve==nil||poison==nil||seal==nil||!claim.DirectPool||maximum==0{return errors.New("FI direct generation capacity authority incomplete")}
 before,err:=poolGenerationOccupancy(pool,claim.GenerationID)
 if err!=nil{return errors.Join(err,poison())}
 if before!=0{return errors.Join(errors.New("FI direct pool has interrupted provisional bytes requiring reconciliation"),poison())}
 ceiling,err:=directPoolClaimCeiling(source,claim,maximum)
 if err!=nil{return err}
 const metadata=uint64(1<<20)
 if ceiling>^uint64(0)-metadata{return errors.New("FI direct pool reservation overflow")}
 peak:=ceiling+metadata
 finish,err:=reserve(peak)
 if err!=nil{return err}
 if finish==nil{return errors.Join(errors.New("FI direct pool reservation missing settlement"),poison())}
 g,opErr:=seal(ctx,ceiling)
 after,err:=poolGenerationOccupancy(pool,claim.GenerationID)
 if err!=nil||after>peak{return errors.Join(opErr,err,fmt.Errorf("FI direct pool footprint %d exceeds or cannot prove %d reserved bytes",after,peak),poison())}
 if err:=finish(after);err!=nil{return errors.Join(opErr,err,poison())}
 if opErr!=nil{return opErr}
 size,err:=poolGenerationSize(g)
 if err!=nil||g.GenerationID!=claim.GenerationID||size!=after||after==0{return errors.Join(err,errors.New("FI direct pool result differs from charged generation"),poison())}
 return nil
}
