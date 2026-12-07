// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import(
 "context"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/usn"
)

type freshNativeSeedHandle struct{ file *os.File; index int }
type freshNativeSeedInstall struct{
 placement usn.BoundedFreshSourcePlacement
 routes []usn.BoundedFreshSeedRoute
 handles map[string]freshNativeSeedHandle
 auditWriterSID string
}
func(n *freshNativeSeedInstall)close()error{
 var err error
 for path,h:=range n.handles{
  if h.file!=nil{err=errors.Join(err,h.file.Close());h.file=nil;n.handles[path]=h}
 }
 return err
}

// Create all directories and exact initial files BEFORE the final native
// seed scan. Retain exclusive creation handles through ACL sealing; no
// temporary additional writer ACE or runtime capacity bypass is needed.
func(n *freshNativeSeedInstall)create(sids ficustody.IndependentWriterSIDs,created *[]independentCreatedCustody)error{
 if len(n.routes)==0||len(n.routes)!=len(n.placement.SourceGUIDs)||n.handles!=nil{return ficustody.ErrAccountingAccess}
 n.handles=map[string]freshNativeSeedHandle{}
 for _,route:=range n.routes{
  src,err:=ficustody.BoundedLeafSDDL(sids,ficustody.USNProducer,ficustody.ACLProducerCapture)
  if err!=nil{return err}
  names,obs:=usncapture.BoundedFreshSeedFileNames(route.ObservationDir!="")
  queueACL,err:=ficustody.BoundedUSNQueueSDDL(sids)
  if err!=nil{return err}
  if err:=n.createDirectory(route.QueueDir,queueACL,created);err!=nil{return err}
  for _,name:=range names{if err:=n.createFile(filepath.Join(route.QueueDir,name),src,created);err!=nil{return err}}
  if route.ObservationDir==""{continue}
  owner:=ficustody.GovernedProducer
  if sids.GovernedObservation!=""{owner=ficustody.GovernedObservationProducer}
  lane,err:=n.placement.Placement.Lane(route.Drive,owner)
  if err!=nil{return err}
  if route.ObservationDir!=filepath.Join(lane.Producer.State,"observations",route.Source.CaptureScopeID){return ficustody.ErrAccountingAccess}
  own,err:=ficustody.BoundedLeafSDDL(sids,owner,ficustody.ACLProducerState)
  if err!=nil{return err}
  if err:=n.createDirectory(filepath.Dir(route.ObservationDir),own,created);err!=nil{return err}
  if err:=n.createDirectory(route.ObservationDir,own,created);err!=nil{return err}
  for _,name:=range obs{if err:=n.createFile(filepath.Join(route.ObservationDir,name),own,created);err!=nil{return err}}
 }
 return nil
}
func(n *freshNativeSeedInstall)createDirectory(path,sddl string,created *[]independentCreatedCustody)error{
 if !filepath.IsAbs(path){return ficustody.ErrAccountingAccess}
 if err:=os.Mkdir(path,0700);err!=nil{return err}
 info,err:=os.Lstat(path)
 if err!=nil{return err}
 *created=append(*created,independentCreatedCustody{object:ficustody.IndependentInstallObject{Path:path,Directory:true,SDDL:sddl},info:info})
 prior,err:=captureNamedSecurityDescriptorSDDL(path)
 if err!=nil{return err}
 (*created)[len(*created)-1].previousSDDL=prior
 return nil
}
func(n *freshNativeSeedInstall)createFile(path,sddl string,created *[]independentCreatedCustody)error{
 if !filepath.IsAbs(path){return ficustody.ErrAccountingAccess}
 f,err:=os.OpenFile(path,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
 if err!=nil{return err}
 info,err:=f.Stat()
 if err!=nil{_ =f.Close();return err}
 index:=len(*created)
 *created=append(*created,independentCreatedCustody{object:ficustody.IndependentInstallObject{Path:path,SDDL:strings.ReplaceAll(sddl,"OICI","")},info:info})
 n.handles[path]=freshNativeSeedHandle{f,index}
 prior,err:=captureNamedSecurityDescriptorSDDL(path)
 if err!=nil{return err}
 (*created)[index].previousSDDL=prior
 return nil
}
func(n *freshNativeSeedInstall)commit(sids ficustody.IndependentWriterSIDs,created []independentCreatedCustody)error{
 seeds,err:=usn.PrepareBoundedFreshSeeds(context.Background(),n.placement,sids,n.routes,n.auditWriterSID)
 if err!=nil{return err}
 if len(seeds)!=len(n.routes){return ficustody.ErrAccountingAccess}
 // Build and validate every payload before the first write.
 type payload struct{path string;raw []byte}
 var writes []payload
 seen:=map[string]bool{}
 add:=func(dir string,files []usncapture.BoundedFreshSeedFile)error{
  for _,f:=range files{
   path:=filepath.Join(dir,f.Name)
   h,ok:=n.handles[path]
   if !ok||h.file==nil||seen[path]||len(f.Bytes)==0||h.index<0||h.index>=len(created)||created[h.index].object.Path!=path{return ficustody.ErrAccountingAccess}
   seen[path]=true
   writes=append(writes,payload{path,f.Bytes})
  }
  return nil
 }
 for i,seed:=range seeds{
  p,err:=usncapture.BuildBoundedFreshSeedPayloads(seed)
  if err!=nil{return err}
  r:=n.routes[i]
  if seed.Source.ScopeID!=r.Source.CaptureScopeID||(len(p.Governed)>0)!=(r.ObservationDir!=""){return ficustody.ErrAccountingAccess}
  if err:=add(r.ObservationDir,p.Governed);err!=nil{return err}
  if err:=add(r.QueueDir,p.Source);err!=nil{return err}
 }
 if len(writes)!=len(n.handles){return ficustody.ErrAccountingAccess}
 for _,w:=range writes{
  h:=n.handles[w.path]
  info,err:=os.Lstat(w.path)
  if err!=nil||!created[h.index].rollbackIdentityMatches(info){return errors.Join(err,ficustody.ErrAccountingAccess)}
  // Once a write starts, only exact expected bytes may be rolled back.
  // A partial or ambiguous write preserves the whole sealed tree.
  created[h.index].seedBytes=append([]byte(nil),w.raw...)
  count,err:=h.file.Write(w.raw)
  if err!=nil||count!=len(w.raw){return errors.Join(err,fmt.Errorf("FI partial native seed write %s",w.path))}
  if err:=h.file.Sync();err!=nil{return err}
  err=h.file.Close()
  h.file=nil
  n.handles[w.path]=h
  if err!=nil{return err}
  if !created[h.index].rollbackIdentityMatches(infoForFreshSeed(w.path)){return ficustody.ErrAccountingAccess}
 }
 for i,seed:=range seeds{
  r:=n.routes[i]
  if err:=usncapture.VerifyBoundedFreshSeedPayloads(r.QueueDir,r.ObservationDir,seed);err!=nil{return err}
 }
 return nil
}
