// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package config

import (
 "fmt"
 "strconv"
 "strings"
)

// ServiceCPUSettings controls the six non-producer processes independently.
// Zero denotes an omitted legacy setting; explicit values are 1-100.
type ServiceCPUSettings struct {
 Sender, StorageAuthority, USNReader, ObjReader, CRLRefresher, RootConfigUpdater int
}
type ServiceCPUEntry struct {
 Prefix string
 Percent int
}
func(s ServiceCPUSettings) Entries() []ServiceCPUEntry {
 return []ServiceCPUEntry{
  {"sender",s.Sender},{"storage_authority",s.StorageAuthority},
  {"usn_reader",s.USNReader},{"obj_reader",s.ObjReader},
  {"crl_refresher",s.CRLRefresher},{"root_config_updater",s.RootConfigUpdater},
 }
}
func(s ServiceCPUSettings) Validate()error{
 for _,entry:=range s.Entries(){
  if entry.Percent<0||entry.Percent>100{return fmt.Errorf("%s.max_cpu_percent outside 1-100",entry.Prefix)}
 }
 return nil
}
func assignServiceCPUSetting(s *ServiceCPUSettings,key,raw string)(bool,error){
 prefix,field,ok:=strings.Cut(key,".")
 if !ok||field!="max_cpu_percent"{return false,nil}
 var target *int
 switch prefix{
 case "sender":target=&s.Sender
 case "storage_authority":target=&s.StorageAuthority
 case "usn_reader":target=&s.USNReader
 case "obj_reader":target=&s.ObjReader
 case "crl_refresher":target=&s.CRLRefresher
 case "root_config_updater":target=&s.RootConfigUpdater
 default:return false,nil
 }
 n,err:=strconv.ParseUint(raw,10,32)
 if err!=nil||n<1||n>100{return true,fmt.Errorf("%s must be an integer from 1 to 100",key)}
 *target=int(n)
 return true,nil
}
