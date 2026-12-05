// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package securityevent

import (
 "context"
 "path/filepath"
 "strconv"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

type selfReadPolicyKey struct{}
type selfReadPolicy struct{
 images map[string]string
 governedSID,commonImage string
}

// WithConfiguredSelfReads configures a narrow publication filter. Native
// Security capture and bookmark continuity remain unchanged. A recorded
// SID/image match is not proof of historical executable signing identity.
func WithConfiguredSelfReads(ctx context.Context,c config.Config) context.Context{
 if c.Storage.InstallRoot==""||!filepath.IsAbs(c.Storage.InstallRoot)||c.Storage.IndependentWriters.Validate()!=nil{return ctx}
 w:=c.Storage.IndependentWriters
 images:=map[string]string{}
 for _,p:=range []struct{name,sid string}{
  {"fi-collector.exe",w.Server},
  {"fi-server-baseline.exe",w.Server},
  {"fi-governed-root-collector.exe",w.Governed},
 }{
  images[strings.ToLower(filepath.Join(c.Storage.InstallRoot,p.name))]=p.sid
 }
 return context.WithValue(ctx,selfReadPolicyKey{},selfReadPolicy{images:images,governedSID:w.Governed,commonImage:strings.ToLower(filepath.Join(c.Storage.InstallRoot,"fi-collector.exe"))})
}

func configuredSelfRead(ctx context.Context,e records.WindowsSecurityEventObservation)bool{
 p,ok:=ctx.Value(selfReadPolicyKey{}).(selfReadPolicy)
 if !ok||e.AuditResult!=records.WindowsSecurityAuditSuccess||e.ObjectType!="File"||e.ObjectName==""||e.SubjectUserSID==""{return false}
 if e.EventID!="4656"&&e.EventID!="4663"{return false}
 image:=strings.ToLower(e.ProcessName)
 if !filepath.IsAbs(image){return false}
 if p.images[image]!=e.SubjectUserSID&&!(image==p.commonImage&&e.SubjectUserSID==p.governedSID){return false}
 // FILE_READ_DATA, FILE_READ_EA, FILE_READ_ATTRIBUTES, READ_CONTROL,
 // SYNCHRONIZE only. Unknown rights, writes, deletes and audit or
 // permission changes remain evidence.
 if !strings.HasPrefix(e.AccessMask,"0x"){return false}
 mask,err:=strconv.ParseUint(e.AccessMask[2:],16,32)
 const readMask=uint64(0x120089)
 return err==nil&&mask!=0&&mask & ^readMask==0
}
