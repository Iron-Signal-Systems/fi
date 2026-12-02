// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package objbroker

import (
 "context"
 "errors"
 "fmt"
 "io"
 "os"
 "testing"
 "time"

 "golang.org/x/sys/windows"
)

// Native Windows pipe test independent of installed FI services. It verifies
// the overlapped read's completed byte count and cancellation, rather than
// declaring SCM service identity acceptance from a mocked local connection.
func TestGovernedOverlappedPipeReadAndCancellation(t *testing.T){
 path,err:=windows.UTF16PtrFromString(fmt.Sprintf(`\\.\pipe\FI-TEST-GOVERNED-%d-%d`,os.Getpid(),time.Now().UnixNano()))
 if err!=nil{t.Fatal(err)}
 server,err:=windows.CreateNamedPipe(path,pipeAccessDuplex|fileFlagFirstPipeInstance|windows.FILE_FLAG_OVERLAPPED,pipeRejectRemoteClients,1,pipeBufferSize,pipeBufferSize,0,nil)
 if err!=nil{t.Fatal(err)}
 defer windows.CloseHandle(server)
 client,err:=windows.CreateFile(path,windows.GENERIC_READ|windows.GENERIC_WRITE,0,nil,windows.OPEN_EXISTING,windows.FILE_FLAG_OVERLAPPED,0)
 if err!=nil{t.Fatal(err)}
 defer windows.CloseHandle(client)
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
 _,err=governedOverlapped(ctx,server,func(ov *windows.Overlapped,_ *uint32)error{return windows.ConnectNamedPipe(server,ov)})
 if err!=nil&&!errors.Is(err,windows.ERROR_PIPE_CONNECTED){t.Fatal(err)}
 want:=[]byte("FI exact native response bytes")
 done:=make(chan error,1)
 go func(){
  got:=make([]byte,len(want))
  _,err:=io.ReadFull(governedPipeIO{ctx,server},got)
  if err==nil&&string(got)!=string(want){err=fmt.Errorf("native bytes=%q want=%q",got,want)}
  done<-err
 }()
 time.Sleep(50*time.Millisecond)
 if err:=writeAll(governedPipeIO{ctx,client},want);err!=nil{t.Fatal(err)}
 if err:=<-done;err!=nil{t.Fatal(err)}
 readCtx,stop:=context.WithTimeout(ctx,50*time.Millisecond);defer stop()
 if _,err:=(governedPipeIO{readCtx,server}).Read(make([]byte,1));!errors.Is(err,context.DeadlineExceeded){
  t.Fatalf("pending read did not cancel: %v",err)
 }
 if err:=verifyGovernedPipePeer(client,true,"FI-Nonexistent-Test-Service");err==nil{t.Fatal("unregistered server accepted as dedicated service")}
}
