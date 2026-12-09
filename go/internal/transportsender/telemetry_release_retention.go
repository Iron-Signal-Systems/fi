// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import(
 "context"
 "errors"
 "os"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

// A bounded retention pass works on one exact release object and at
// most this many completed claims. No recursive inventory of the host.
const MaxTelemetryRetentionClaims=256

type TelemetryReleaseRetirement struct{
 Name,SHA256 string
 Bytes uint64
 Members []spool.ReleasedBatch
}

// InspectTelemetryReleaseRetirement returns an exact deletion candidate
// only when every member has an acknowledged, fully reclaimed completed
// claim and no publisher can replay its release. The caller must supply
// ALL pending publisher memberships, and hold the single telemetry
// publisher/rollover owner fence from inspection through deletion.
// A false result means preserve the release; no mutation takes place.
func InspectTelemetryReleaseRetirement(ctx context.Context,r TelemetrySealRoute,sourceID,name string,completedIDs []string,pending []spool.ReleasedBatch)(TelemetryReleaseRetirement,bool,error){
 var zero TelemetryReleaseRetirement
 if ctx==nil||sourceID==""||len(completedIDs)>MaxTelemetryRetentionClaims{return zero,false,errors.New("FI telemetry: release retention admission differs")}
 if err:=ctx.Err();err!=nil{return zero,false,err}
 if err:=r.validate();err!=nil{return zero,false,err}
 members,sha,size,err:=spool.ReadExactCheckpointRelease(filepath.Join(filepath.Dir(r.Spool),"release"),name)
 if err!=nil{return zero,false,err}
 blocked:=map[string]spool.ReleasedBatch{}
 for _,m:=range pending{
  key:=strings.ToLower(m.BatchID)
  if prior,ok:=blocked[key];ok&&prior!=m{return zero,false,errors.New("FI telemetry: conflicting pending memberships")}
  blocked[key]=m
 }
 want:=map[string]spool.ReleasedBatch{}
 for _,m:=range members{
  key:=strings.ToLower(m.BatchID)
  if p,ok:=blocked[key];ok{
   if p!=m{return zero,false,errors.New("FI telemetry: pending release membership conflict")}
   return zero,false,nil
  }
  want[key]=m
  // A live original (including a half-published pair) always blocks
  // removal. A missing original alone does not prove an ACK.
  for _,suffix:=range []string{".jsonl",".manifest.json"}{
   if _,err:=os.Lstat(filepath.Join(r.Spool,"batch-"+m.BatchID+suffix));err==nil{return zero,false,nil}else if !errors.Is(err,os.ErrNotExist){return zero,false,err}
  }
 }
 seen:=map[string]bool{}
 covered:=map[string]bool{}
 for _,id:=range completedIDs{
  if err:=ctx.Err();err!=nil{return zero,false,err}
  key:=strings.ToLower(id)
  if !independentClaimSafeID(id)||seen[key]{return zero,false,errors.New("FI telemetry: duplicate or invalid completed claim identity")}
  seen[key]=true
  c,err:=loadIndependentClaimIntent(filepath.Join(r.ClaimRoot,"completed-"+id))
  if err!=nil{return zero,false,err}
  intersects:=false
  for _,m:=range c.Members{if _,ok:=want[strings.ToLower(m.BatchID)];ok{intersects=true;break}}
  if !intersects{continue}
  proof,err:=InspectTelemetryRetirement(ctx,r,sourceID,id)
  if err!=nil{return zero,false,err}
  if proof.RetiredSource||proof.Sealed{continue}
  for _,m:=range c.Members{
   key:=strings.ToLower(m.BatchID)
   expected,ok:=want[key]
   if !ok{continue}
   if expected!=(spool.ReleasedBatch{BatchID:m.BatchID,ManifestSHA256:m.ManifestSHA256,DataSHA256:m.DataSHA256,RecordCount:m.RecordCount})||covered[key]{return zero,false,errors.New("FI telemetry: conflicting acknowledged release coverage")}
   covered[key]=true
  }
 }
 if len(covered)!=len(want){return zero,false,nil}
 return TelemetryReleaseRetirement{Name:name,SHA256:sha,Bytes:size,Members:members},true,nil
}
