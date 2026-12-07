// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "os"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

func routedFixture(t *testing.T)(*ProducerCustodyRoutes,*routeCapacityFixture){
 t.Helper()
 f:=&routeCapacityFixture{denies:map[string]error{}}
 return &ProducerCustodyRoutes{working:&RootCapacity{client:f,root:"working"},spillover:&RootCapacity{client:f,root:"spill"},workingPath:t.TempDir(),spilloverPath:t.TempDir()},f
}
func TestRoutedEvidenceSpilloverAndIdempotentRestart(t *testing.T){
 r,f:=routedFixture(t)
 key:=strings.Repeat("a",64)
 data:=[]byte("exact original evidence")
 f.denies["working"]=ficustody.ErrWorkingCapacity
 result,err:=r.WriteImmutableEvidence(context.Background(),key,data)
 if err!=nil||result.Destination!=ficustody.SpilloverDestination{t.Fatal(result,err)}
 _,want:=routeFileNames(r.spilloverPath,key)
 if result.Path!=want{t.Fatal(result)}
 if got,err:=os.ReadFile(want);err!=nil||string(got)!=string(data){t.Fatal("wrong payload",err)}
 delete(f.denies,"working")
 before:=len(f.requests)
 // A fresh route instance represents a restarted owner with the same
 // authority inventory and directories.
 resumed:=&ProducerCustodyRoutes{working:r.working,spillover:r.spillover,workingPath:r.workingPath,spilloverPath:r.spilloverPath}
 again,err:=resumed.WriteImmutableEvidence(context.Background(),key,data)
 if err!=nil||again!=result||len(f.requests)!=before{t.Fatal("duplicate allocation or route",again,err)}
 next,err:=resumed.WriteImmutableEvidence(context.Background(),strings.Repeat("b",64),data)
 if err!=nil||next.Destination!=ficustody.WorkingDestination{t.Fatal("working not preferred again",next,err)}
}
func TestRoutedEvidenceIntentOnlyKeepsOriginalDestination(t *testing.T){
 r,f:=routedFixture(t)
 key:=strings.Repeat("c",64);data:=[]byte("source")
 sum:=sha256.Sum256(data)
 raw,err:=json.Marshal(custodyRouteIntent{custodyRouteVersion,key,ficustody.SpilloverDestination,hex.EncodeToString(sum[:]),uint64(len(data))})
 if err!=nil{t.Fatal(err)}
 intent,_:=routeFileNames(r.spilloverPath,key)
 if err:=os.WriteFile(intent,raw,0600);err!=nil{t.Fatal(err)}
 f.denies["spill"]=ficustody.ErrWorkingCapacity
 if _,err:=r.WriteImmutableEvidence(context.Background(),key,data);!errors.Is(err,ficustody.ErrWorkingCapacity){t.Fatal(err)}
 if len(f.requests)!=1||f.requests[0]!="spill"{t.Fatal("changed destination",f.requests)}
 delete(f.denies,"spill")
 result,err:=r.WriteImmutableEvidence(context.Background(),key,data)
 if err!=nil||result.Destination!=ficustody.SpilloverDestination{t.Fatal(result,err)}
}
func TestRoutedEvidenceRejectsUncertainOrChangedFiles(t *testing.T){
 for _,kind:=range []string{"partial","orphan","changed","duplicate"}{
  t.Run(kind,func(t *testing.T){
   r,f:=routedFixture(t)
   key:=strings.Repeat("d",64);data:=[]byte("source")
   intent,path:=routeFileNames(r.workingPath,key)
   switch kind{
   case "partial":if err:=os.WriteFile(intent+".open",[]byte("partial"),0600);err!=nil{t.Fatal(err)}
   case "orphan":if err:=os.WriteFile(path,data,0600);err!=nil{t.Fatal(err)}
   case "changed":if err:=os.WriteFile(intent,[]byte("wrong"),0600);err!=nil{t.Fatal(err)}
   case "duplicate":
    sum:=sha256.Sum256(data)
    for _,x:=range []struct{dir string;dest ficustody.CustodyDestination}{{r.workingPath,ficustody.WorkingDestination},{r.spilloverPath,ficustody.SpilloverDestination}}{
     p,_:=routeFileNames(x.dir,key)
     raw,_:=json.Marshal(custodyRouteIntent{custodyRouteVersion,key,x.dest,hex.EncodeToString(sum[:]),uint64(len(data))})
     if err:=os.WriteFile(p,raw,0600);err!=nil{t.Fatal(err)}
    }
   }
   if _,err:=r.WriteImmutableEvidence(context.Background(),key,data);!errors.Is(err,ficustody.ErrReclamationProof)||len(f.requests)!=0||len(f.poisoned)==0{t.Fatal("uncertain state admitted",err,f.requests,f.poisoned)}
  })
 }
}

func TestArchiveRouteUsesPoolEvenWhenWorkingAvailable(t *testing.T){
 r,f:=routedFixture(t)
 key:=strings.Repeat("e",64);data:=[]byte("compressed archive")
 result,err:=r.writeImmutableEvidence(context.Background(),key,data,true)
 if err!=nil||result.Destination!=ficustody.SpilloverDestination||len(f.requests)!=1||f.requests[0]!="spill"{t.Fatal(result,err,f.requests)}
 f.denies["spill"]=ficustody.ErrWorkingCapacity
 if _,err:=r.writeImmutableEvidence(context.Background(),strings.Repeat("f",64),data,true);!errors.Is(err,ficustody.ErrWorkingCapacity){t.Fatal(err)}
 if len(f.requests)!=2||f.requests[1]!="spill"{t.Fatal("archive fell back to working")}
 if again,err:=r.writeImmutableEvidence(context.Background(),key,data,true);err!=nil||again!=result||len(f.requests)!=2{t.Fatal("archive replay allocated again",err)}
 other:=strings.Repeat("1",64)
 if _,err:=r.WriteImmutableEvidence(context.Background(),other,data);err!=nil{t.Fatal(err)}
 if _,err:=r.writeImmutableEvidence(context.Background(),other,data,true);!errors.Is(err,ficustody.ErrReclamationProof){t.Fatal("existing working route relocated",err)}
}
