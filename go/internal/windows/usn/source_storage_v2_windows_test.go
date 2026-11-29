// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package usn

import(
 "errors"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
)

func TestV2CustodyWriterRootNativeVolumePreflight(t *testing.T){
 cfg:=config.Config{
  Collector:config.CollectorSettings{USNMode:"volume-source-v1"},
  Storage:config.StorageSettings{
   CustodyRoot:`C:\ProgramData\FI\custody`,
   USNCaptureDir:`C:\ProgramData\FI\custody\volumes`,
   SpoolDir:`C:\ProgramData\FI\custody\spool`,
   StageDir:`C:\ProgramData\FI\custody\stage`,
   StateDir:`C:\ProgramData\FI\custody\state`,
  },
 }
 const first=`\\?\Volume{11111111-2222-3333-4444-555555555555}\`
 const other=`\\?\Volume{66666666-7777-8888-9999-aaaaaaaaaaaa}\`
 resolve:=func(path string)(string,error){
  if path==""{return "",errors.New("empty")}
  return first,nil
 }
 got,err:=verifyFirstReleaseCustodyWriterVolume(cfg,resolve)
 if err!=nil||got!=`\\?\volume{11111111-2222-3333-4444-555555555555}\`{
  t.Fatalf("single root FI custody refused: %q %v",got,err)
 }
 escaped:=func(path string)(string,error){
  if path==cfg.Storage.StageDir{return other,nil}
  return first,nil
 }
 if _,err:=verifyFirstReleaseCustodyWriterVolume(cfg,escaped);err==nil{
  t.Fatal("FI sender staged outside actual custody volume")
 }
 missing:=cfg
 missing.Storage.CustodyRoot=""
 if _,err:=verifyFirstReleaseCustodyWriterVolume(missing,resolve);err==nil{
  t.Fatal("missing source native custody root was authorized")
 }
 failed:=func(path string)(string,error){return "",errors.New("unproven")}
 if _,err:=verifyFirstReleaseCustodyWriterVolume(cfg,failed);err==nil{
  t.Fatal("unresolved FI NTFS volume accepted")
 }
}
