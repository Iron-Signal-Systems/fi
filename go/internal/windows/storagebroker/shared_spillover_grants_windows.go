// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

// sharedSpilloverGrants extends the existing native service SID grants
// using only the quiescent, verified shared pool inventory. No caller
// can select a partition, volume, budget or service identity. The
// sender shares each partition's accounting capability for its private
// receipt allocations and authenticated reclamation. Native leaf ACLs
// continue to deny private producer writes and protected archive access.
// The sender alone receives the ordinary delivery root's protected
// compression grant. Its alternate receipt reservations automatically
// select transaction admission through the authenticated session grant.
func sharedSpilloverGrants(c StartupConfig,roots []ficustody.BoundedRootWitness,principals map[string]string,poolInventory []ficustody.AccountedRoot)([]ficustody.AccountingGrant,error){
 grants,err:=independentPlacementGrants(c,roots,principals)
 if err!=nil{return nil,err}
 if len(writerRolesForPlacement(c.Placement))!=6{return nil,ficustody.ErrAccountingAccess}
 partitions,err:=ficustody.PlanSpilloverPartitions(c.Placement)
 if err!=nil{return nil,err}
 if len(poolInventory)!=len(partitions)+1{return nil,ficustody.ErrAccountingAccess}
 var pool ficustody.BoundedRootWitness
 for _,w:=range roots{if w.Spec==c.Placement.SenderPool{pool=w}}
 poolID:=strings.ToLower(pool.Identity.FinalPath)
 volume:=strings.ToLower(pool.VolumeGUID)
 if poolID==""||volume==""||pool.Identity.FileIndex==0{return nil,ficustody.ErrAccountingAccess}
 expected:=map[string]string{poolID:principals["FISender"]}
 for _,part:=range partitions{
  id:=poolID+"\\"+ficustody.SpilloverDirectoryName+"\\"+strings.ToLower(filepath.Base(part.Path))
  principal:=principals[roleForProducer(part.Lane.Producer.ID)]
  if principal==""||expected[id]!=""{return nil,ficustody.ErrAccountingAccess}
  expected[id]=principal
 }
 receipts,compression,err:=sharedPoolDrainWorkspace(c)
 if err!=nil{return nil,err}
 for _,r:=range poolInventory{
  principal:=expected[r.ID]
  if principal==""||r.SharedPoolID!=poolID||r.VolumeID!=volume||
   r.LimitBytes!=pool.Spec.MaxBytes||r.MinFreeBytes!=pool.Spec.MinFreeBytes||
   r.ProducerID!=""{return nil,ficustody.ErrAccountingAccess}
  delete(expected,r.ID)
  if r.ID==poolID{
   if r.TransactionHeadroomBytes!=receipts||r.ProcessingHeadroomBytes!=compression{return nil,ficustody.ErrAccountingAccess}
   found:=false
   for i:=range grants{
    if grants[i].Principal==principals["FISender"]{grants[i].ProcessingRoots=append(grants[i].ProcessingRoots,poolID);found=true;break}
   }
   if !found{return nil,ficustody.ErrAccountingAccess}
   continue
  }
  if r.TransactionHeadroomBytes!=0||r.ProcessingHeadroomBytes!=0{return nil,ficustody.ErrAccountingAccess}
  found:=false
  for i:=range grants{
   if grants[i].Principal!=principal{continue}
   for _,id:=range grants[i].Roots{if id==r.ID{return nil,ficustody.ErrAccountingAccess}}
   grants[i].Roots=append(grants[i].Roots,r.ID)
   found=true
   break
  }
  if !found{return nil,ficustody.ErrAccountingAccess}
  // Both authorized service identities settle actual bytes in the same
  // physical partition. No second allowance or independent pool exists.
  found=false
  for i:=range grants{
   if grants[i].Principal!=principals["FISender"]{continue}
   for _,id:=range grants[i].Roots{if id==r.ID{return nil,ficustody.ErrAccountingAccess}}
   grants[i].Roots=append(grants[i].Roots,r.ID)
   grants[i].TransactionRoots=append(grants[i].TransactionRoots,r.ID)
   found=true
   break
  }
  if !found{return nil,ficustody.ErrAccountingAccess}
 }
 if len(expected)!=0{return nil,ficustody.ErrAccountingAccess}
 return grants,nil
}
