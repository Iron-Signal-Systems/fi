// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
//go:build windows
package ntfs
import("context";"errors";"bytes";"testing")
func TestBackgroundIOGateAllowsNormalWorkUnchanged(t *testing.T){
 if err:=waitForBackgroundIO(context.Background());err!=nil{t.Fatal(err)}
}
func TestBackgroundIOGateChecksBeforeEveryContentChunk(t *testing.T){
 n:=0
 ctx:=WithBackgroundIOGate(context.Background(),func(context.Context)error{n++;return nil})
 buf:=make([]byte,3)
 reader:=contextReader{ctx:ctx,reader:bytes.NewReader([]byte("abc"))}
 if _,err:=reader.Read(buf);err!=nil{t.Fatal(err)}
 if n!=1{t.Fatalf("gate invoked %d times",n)}
}
func TestBackgroundIOGateInterruptsContentRead(t *testing.T){
 ctx:=WithBackgroundIOGate(context.Background(),func(context.Context)error{return errors.New("production pressure pause failed")})
 reader:=contextReader{ctx:ctx,reader:bytes.NewReader([]byte("abc"))}
 buf:=make([]byte,3)
 if n,err:=reader.Read(buf);n!=0||err==nil{t.Fatalf("gate allowed content read: n=%d err=%v",n,err)}
}
