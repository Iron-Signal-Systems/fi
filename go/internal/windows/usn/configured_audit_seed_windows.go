// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package usn

import (
 "context"
 "errors"
 "io"
 "os"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

// PrepareFreshConfiguredAuditSeed extends the already native-verified
// original custody snapshot on the audit volume only. A fresh helper
// directory must be empty: no preexisting descendant can bypass the
// independently proven ACL. The installer must call this AFTER applying
// the exact approved helper ACL and BEFORE selecting the journal boundary.
// No recursive archive or general program/data enumeration is needed.
func PrepareFreshConfiguredAuditSeed(ctx context.Context,p BoundedFreshSourcePlacement,writerSID string,native ficustody.BoundedNativeSeed)(ficustody.Snapshot,string,error){
 var zero ficustody.Snapshot
 snap:=native.Snapshot
 if ctx==nil{return zero,"",ficustody.ErrAccountingAccess}
 if err:=ctx.Err();err!=nil{return zero,"",err}
 if p.PrivilegedAuditPath==""||len(p.PrivilegedAuditPath)<3{return zero,"",ficustody.ErrAccountingAccess}
 drive:=strings.ToUpper(p.PrivilegedAuditPath[:1])
 if p.SourceGUIDs[drive]==""{return zero,"",ficustody.ErrAccountingAccess}
 if !strings.EqualFold(p.SourceGUIDs[drive],snap.Volume.VolumeGUID){return snap,"",nil}
 if writerSID==""||len(snap.ConfiguredRoots)!=0||len(snap.AdditionalRoots)>1{return zero,"",ficustody.ErrAccountingAccess}
 before,err:=ficustody.ReadConfiguredNativeRoot(p.PrivilegedAuditPath,records.USNRootConfiguredStorage,writerSID,snap.Volume)
 if err!=nil{return zero,"",err}
 if err:=requireEmptyFreshAuditDirectory(p.PrivilegedAuditPath);err!=nil{return zero,"",err}
 after,err:=ficustody.ReadConfiguredNativeRoot(p.PrivilegedAuditPath,records.USNRootConfiguredStorage,writerSID,snap.Volume)
 if err!=nil||before!=after{return zero,"",errors.Join(err,ficustody.ErrAccountingAccess)}
 var pool *records.NTFSObjectIdentity
 if len(snap.AdditionalRoots)==1{pool=&snap.AdditionalRoots[0]}
 for _,edge:=range snap.Directories{
  if edge.Directory==before.Root.Identity{return zero,"",ficustody.ErrAccountingAccess}
 }
 for _,id:=range snap.Tainted{if id==before.Root.Identity{return zero,"",ficustody.ErrAccountingAccess}}
 snap.ConfiguredRoots=[]records.USNAdditionalExclusionRoot{before.Root}
 if _,err:=usncapture.ConfiguredRootInventoryDigest(snap.Root,pool,snap.ConfiguredRoots);err!=nil{return zero,"",err}
 digest,err:=BoundedWitnessHash(before)
 if err!=nil{return zero,"",err}
 return snap,digest,nil
}

func requireEmptyFreshAuditDirectory(path string)error{
 f,err:=os.Open(path)
 if err!=nil{return err}
 defer f.Close()
 names,err:=f.Readdirnames(1)
 if len(names)!=0||err!=io.EOF{return errors.Join(err,errors.New("FI fresh privileged audit directory is not empty"))}
 return nil
}
