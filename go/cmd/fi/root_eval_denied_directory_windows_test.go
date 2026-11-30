// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//go:build windows

package main

import (
 "context"
 "errors"
 "fmt"
 "os"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/rooteval"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
)

func deniedSourceDirectoryError(path string)error{
 return fmt.Errorf("%w: %w",ntfs.ErrDirectoryEnumerationSource,
  &os.PathError{Op:"open",Path:path,Err:os.ErrPermission})
}

func TestFIv1ServerBaselineDeniedWindowsTempRecordsDurableCoverageGap(t *testing.T){
 path:=`C:\Windows\Temp`
 var observedKind,observedScope string
 var observed serverBaselineErrorEnvelope
 calls:=0
 var counts rooteval.Counters
 handled,err:=recordBaselineDirectoryAccessGap(
  context.Background(),deniedSourceDirectoryError(path),
  "volume-C","C:\\",path,"run-first","ServerBaselineCollectionError",17,
  &counts,func(kind,scope string,payload any)error{
   calls++
   observedKind,observedScope=kind,scope
   var ok bool
   observed,ok=payload.(serverBaselineErrorEnvelope)
   if !ok{return errors.New("server baseline gap does not preserve source envelope")}
   return nil
  })
 if err!=nil||!handled{t.Fatalf("C: Windows Temp denied must be recorded and permit sibling work: handled=%t err=%v",handled,err)}
 if calls!=1||counts.CollectionErrors!=1||observedKind!="ServerBaselineCollectionError"||
    observedScope!="volume-C"||observed.Version!="fi-server-baseline-error/1"||
    observed.RunID!="run-first"||observed.Root!="C:\\"||
    observed.Error.PathDisplay!=path||observed.Error.PathUTF16LEBase64URL==""{
  t.Fatalf("source gap provenance lost: calls=%d counts=%+v envelope=%+v",calls,counts,observed)
 }
 if !strings.Contains(observed.Error.Error,"DirectoryEnumerationIncomplete: AccessDenied")||
    !strings.Contains(observed.Error.Error,"children_staged_before_error=17")||
    !strings.Contains(observed.Error.Error,"unobserved_descendants=unknown"){
  t.Fatalf("missing-subtree scope understated: %+v",observed.Error)
 }
 if got:=rooteval.TraversalOutcome(rooteval.Progress{
  Head:10,Tail:10,Entries:25,FileObservations:24,BatchCount:1,
  CollectionErrors:counts.CollectionErrors});got!="Partial"{
  t.Fatalf("C: source falsely marked complete: %s",got)
 }
}

func TestFIv1GovernedRootDeniedSubtreeRetainsPartialCoverage(t *testing.T){
 var observed spooledCollectionError
 counts:=rooteval.Counters{}
 handled,err:=recordBaselineDirectoryAccessGap(context.Background(),
  deniedSourceDirectoryError(`G:\FI-Test\Restricted`),
  "root-G",`G:\FI-Test`,`G:\FI-Test\Restricted`,"root-run",
  "NTFSCollectionError",0,&counts,func(kind,scope string,payload any)error{
   if kind!="NTFSCollectionError"||scope!="root-G"{return errors.New("wrong provenance")}
   v,ok:=payload.(spooledCollectionError)
   if !ok{return errors.New("wrong native record type")}
   observed=v
   return nil
  })
 if err!=nil||!handled||counts.CollectionErrors!=1||
  !strings.Contains(observed.Error,"unobserved_descendants=unknown"){
  t.Fatalf("governed source gap lost: handled=%t err=%v counts=%+v record=%+v",handled,err,counts,observed)
 }
}

func TestFIv1BaselineDeniedDirectoryDoesNotSuppressQueueOrIntegrityFailure(t *testing.T){
 source:=deniedSourceDirectoryError(`C:\Windows\Temp`)
 scenarios:=[]struct{name string;ctx context.Context;err error}{
  {"FI task queue writer denied",context.Background(),os.ErrPermission},
  {"source directory vanished",context.Background(),fmt.Errorf("%w: %w",ntfs.ErrDirectoryEnumerationSource,os.ErrNotExist)},
  {"source identity changed",context.Background(),errors.New("directory NTFS identity changed")},
  {"pressure gate denied",context.Background(),fmt.Errorf("pressure: %w",os.ErrPermission)},
  {"transient source I/O",context.Background(),fmt.Errorf("%w: transient IO",ntfs.ErrDirectoryEnumerationSource)},
 }
 canceled,cancel:=context.WithCancel(context.Background())
 cancel()
 scenarios=append(scenarios,struct{name string;ctx context.Context;err error}{"canceled",canceled,source})
 for _,tc:=range scenarios{
  t.Run(tc.name,func(t *testing.T){
   counts:=rooteval.Counters{}
   called:=false
   handled,err:=recordBaselineDirectoryAccessGap(tc.ctx,tc.err,"volume-C","C:\\",
    `C:\Windows\Temp`,"run","ServerBaselineCollectionError",0,
    &counts,func(string,string,any)error{called=true;return nil})
   if handled||err!=nil||called||counts.CollectionErrors!=0{
    t.Fatalf("non-source failure suppressed: handled=%t err=%v emitted=%t counts=%+v",
     handled,err,called,counts)
   }
  })
 }
}

func TestFIv1BaselineSourceGapRequiresDurableEmission(t *testing.T){
 counts:=rooteval.Counters{}
 handled,err:=recordBaselineDirectoryAccessGap(context.Background(),
  deniedSourceDirectoryError(`C:\Windows\Temp`),
  "volume-C","C:\\",`C:\Windows\Temp`,"run","ServerBaselineCollectionError",0,
  &counts,func(string,string,any)error{return errors.New("durable FI spool failure")})
 if handled||err==nil||counts.CollectionErrors!=0{
  t.Fatalf("failed emission incorrectly accepted: handled=%t err=%v counts=%+v",handled,err,counts)
 }
}
