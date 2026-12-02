// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package spool

import (
 "context"
 "errors"
 "path/filepath"
 "strings"
 "testing"
 "time"
)

func TestProducerPublicationAndRecoveryIndependentOfBlockedPeer(t *testing.T){
 root:=t.TempDir()
 server:=filepath.Join(root,"collector","spool")
 governed:=filepath.Join(root,"governed-collector","spool")
 usn:=filepath.Join(root,"usn","spool")
 held,err:=AcquirePublishBoundary(server)
 if err!=nil{t.Fatal(err)}
 defer held.Close()
 ctx,cancel:=context.WithTimeout(context.Background(),100*time.Millisecond)
 defer cancel()
 if g,err:=AcquirePublishBoundaryContext(ctx,server);!errors.Is(err,context.DeadlineExceeded){
  if g!=nil{_ = g.Close()}
  t.Fatalf("same producer lock not cancellable: %v",err)
 }
 done:=make(chan error,2)
 for _,dir:=range []string{governed,usn}{
  go func(dir string){
   w,err:=NewWriter(dir,10,CollectorIdentity{ExecutablePath:"test-fi",ExecutableSHA256:strings.Repeat("a",64)})
   if err!=nil{done<-err;return}
   if err=w.Append("Fixture","scope",map[string]string{"lane":dir});err!=nil{_ =w.Abandon();done<-err;return}
   if err=w.Close();err!=nil{done<-err;return}
   batches:=w.FinalizedBatches()
   if len(batches)!=1{done<-errors.New("missing independent verified batch");return}
   v,err:=VerifyManifest(batches[0].ManifestPath)
   if err==nil&&!v.Verified{err=errors.New("independent manifest not verified")}
   done<-err
  }(dir)
 }
 for i:=0;i<2;i++{
  select{case err:=<-done:if err!=nil{t.Fatal(err)}
  case <-time.After(10*time.Second):t.Fatal("healthy producer publication waited for blocked server spool")}
 }
}
