// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package serverbaseline

import (
 "os"
 "path/filepath"
 "testing"
)

func TestFIv1PrivilegedReadRequiresOriginalLiveServerBaselineRun(t *testing.T){
 state:=t.TempDir()
 source:=testSource(t,filepath.Join(t.TempDir(),"ntfs-source"))
 initial,_,err:=OpenInitial(state,source)
 if err!=nil{t.Fatal(err)}
 if err:=VerifyActiveReadAuthority(state,source,initial.RunID);err!=nil{
  t.Fatalf("original active source rejected: %v",err)
 }
 if err:=VerifyActiveReadAuthority(state,source,"another-run");err==nil{
  t.Fatal("invented run ID accepted")
 }
 altered:=source
 altered.VolumeIdentity.VolumeSerial="1234"
 if err:=VerifyActiveReadAuthority(state,altered,initial.RunID);err==nil{
  t.Fatal("changed source serial accepted")
 }
 altered=source;altered.Root=filepath.Join(t.TempDir(),"unrelated")
 if err:=VerifyActiveReadAuthority(state,altered,initial.RunID);err==nil{
  t.Fatal("changed root permitted a privileged read")
 }
 for _,bad:=range []string{"","../escape","\\escape","..hidden","bad\x00run","ads:stream","run|pipe"}{
  if err:=VerifyActiveReadAuthority(state,source,bad);err==nil{
   t.Fatalf("malformed run ID %q accepted",bad)
  }
 }
 dir,err:=SourceStateDir(state,source)
 if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(dir,"run-"+initial.RunID+".json"),[]byte("{}\n"),0600);err!=nil{t.Fatal(err)}
 if err:=VerifyActiveReadAuthority(state,source,initial.RunID);err==nil{
  t.Fatal("a sealed server-baseline run was permitted to continue privileged reads")
 }
}

func TestFIv1PrivilegedReadAcceptsOnlyExplicitReevaluationMarker(t *testing.T){
 state:=t.TempDir()
 source:=testSource(t,filepath.Join(t.TempDir(),"ntfs-source"))
 if _,_,err:=OpenInitial(state,source);err!=nil{t.Fatal(err)}
 next,err:=BeginReevaluation(state,source)
 if err!=nil{t.Fatal(err)}
 if err:=VerifyActiveReadAuthority(state,source,next.RunID);err!=nil{
  t.Fatalf("approved explicit reevaluation rejected: %v",err)
 }
 path:=filepath.Join(state,"server-baselines",source.CaptureScopeID,
  "runs",next.RunID,"started.json")
 if err:=os.Remove(path);err!=nil{t.Fatal(err)}
 if err:=VerifyActiveReadAuthority(state,source,next.RunID);err==nil{
  t.Fatal("deleted explicit run identity still authorized")
 }
}
