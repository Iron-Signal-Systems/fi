//go:build freebsd

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.
package receivertrust

import (
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "syscall"

 "github.com/Iron-Signal-Systems/fi/go/internal/crlpublish"
)

const liveCRLMarker = receiverConfigRoot + "/crl-store.conf"
const liveCRLDirectory = "/var/db/fi/crl"

// Opt-in is part of the immutable trust configuration. Once provisioned,
// missing or malformed dynamic trust fails closed; no legacy CRL fallback.
func activeCRLPath(path string)(string,error){
 var issuerPath string
 switch path {
 case TransportCRLPath: issuerPath=TransportIssuerPath
 case BatchCRLPath: issuerPath=BatchIssuerPath
 default:return path,nil
 }
 marker,err:=os.Lstat(liveCRLMarker)
 if os.IsNotExist(err){return path,nil}
 if err!=nil{return "",err}
 if !marker.Mode().IsRegular()||marker.Mode().Perm()&0022!=0||marker.Sys().(*syscall.Stat_t).Uid!=0||marker.Sys().(*syscall.Stat_t).Nlink!=1||marker.Size()>128{return "",errors.New("unsafe live CRL configuration")}
 content,err:=os.ReadFile(liveCRLMarker);if err!=nil{return "",err}
 if string(content)!="version_id: 1.0\nstore: /var/db/fi/crl\n"{return "",errors.New("invalid live CRL configuration")}
 for dir:=liveCRLDirectory;dir!="/";dir=filepath.Dir(dir){
  st,err:=os.Lstat(dir);if err!=nil{return "",err}
  if !st.IsDir()||st.Mode().Perm()&0022!=0||st.Sys().(*syscall.Stat_t).Uid!=0{return "",fmt.Errorf("unsafe live CRL directory %s",dir)}
 }
 var fs syscall.Statfs_t
 if err:=syscall.Statfs(liveCRLDirectory,&fs);err!=nil{return "",err}
 // FreeBSD mount.h MNT_RDONLY = 0x00000001.
 if fs.Flags&1==0{return "",errors.New("live CRL store must be mounted read-only in the jail")}
 issuer,err:=LoadCertificate(issuerPath);if err!=nil{return "",err}
 resolved:=filepath.Join(liveCRLDirectory,crlpublish.StoreName(issuer))
 info,err:=os.Lstat(resolved);if err!=nil{return "",err}
 if !info.Mode().IsRegular()||info.Mode().Perm()&0022!=0||info.Sys().(*syscall.Stat_t).Uid!=0||info.Sys().(*syscall.Stat_t).Nlink!=1||info.Size()<=0||info.Size()>6<<20{return "",errors.New("unsafe live CRL file")}
 return resolved,nil
}
