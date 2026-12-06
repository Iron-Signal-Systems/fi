// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

func(c StartupConfig) independentCapacity()bool{return c.ProducerCapacity!=(ficustody.ProducerCapacityPolicies{})}

func(c StartupConfig) laneCapacity(lane ficustody.BoundedProducerLane)(ficustody.ProducerLaneCapacity,error){
 plan,err:=ficustody.PlanProducerCapacity(c.Placement,c.ProducerCapacity)
 if err!=nil{return ficustody.ProducerLaneCapacity{},err}
 for _,entry:=range plan{if entry.Lane==lane{return entry,nil}}
 return ficustody.ProducerLaneCapacity{},ficustody.ErrAccountingAccess
}

// A producer gets only its admitted lane IDs. Sender receives its lane
// capability for verified reclamation and metadata authority on each native
// volume plus the single pool. OS ACLs independently govern evidence.
func independentPlacementGrants(c StartupConfig,roots []ficustody.BoundedRootWitness,principals map[string]string)([]ficustody.AccountingGrant,error){
 roles:=writerRolesForPlacement(c.Placement)
 if !c.independentCapacity()||len(principals)!=len(roles)||len(roots)!=len(c.Placement.Working)+1{return nil,ficustody.ErrAccountingAccess}
 plan,err:=ficustody.PlanProducerCapacity(c.Placement,c.ProducerCapacity)
 if err!=nil{return nil,err}
 byPath:=map[string]ficustody.BoundedRootWitness{}
 seenNative:=map[string]bool{}
 for _,w:=range roots{
  path,id:=strings.ToLower(w.Spec.Path),strings.ToLower(w.Identity.FinalPath)
  if path==""||id==""||seenNative[id]||byPath[path].Spec.Path!=""{return nil,ficustody.ErrAccountingAccess}
  byPath[path]=w;seenNative[id]=true
 }
 grants:=map[string]*ficustody.AccountingGrant{}
 seenSID:=map[string]bool{}
 for _,role:=range roles{
  sid:=principals[role]
  if sid==""||seenSID[sid]{return nil,ficustody.ErrAccountingAccess}
  seenSID[sid]=true;grants[role]=&ficustody.AccountingGrant{Principal:sid}
 }
 sender:=grants["FISender"]
 for _,spec:=range c.Placement.Working{
  w:=byPath[strings.ToLower(spec.Path)]
  if w.Spec!=spec{return nil,ficustody.ErrAccountingAccess}
  // Direct sender receipts are charged to the exact volume metadata
  // domain, not to the producer payload budget. No producer gets this grant.
  sender.Roots=append(sender.Roots,strings.ToLower(w.Identity.FinalPath))
 }
 pool:=byPath[strings.ToLower(c.Placement.SenderPool.Path)]
 if pool.Spec!=c.Placement.SenderPool{return nil,ficustody.ErrAccountingAccess}
 sender.Roots=append(sender.Roots,strings.ToLower(pool.Identity.FinalPath))
 for _,entry:=range plan{
  lane:=entry.Lane
  w:=byPath[strings.ToLower(lane.WorkingRoot)]
  if w.Spec.Role!=ficustody.BoundedWorkingRoot||w.Spec.Drive!=lane.Drive{return nil,ficustody.ErrAccountingAccess}
  id,err:=ficustody.ProducerAccountingRootID(w.Identity.FinalPath,lane.Producer.ID)
  if err!=nil{return nil,err}
  g:=grants[roleForProducer(lane.Producer.ID)]
  if g==nil||seenNative[id]{return nil,ficustody.ErrAccountingAccess}
  seenNative[id]=true
  g.Roots=append(g.Roots,id)
  if lane.Producer.ID==ficustody.SecurityProducer{
   stateID,err:=ficustody.SecurityContinuityRootID(w.Identity.FinalPath);if err!=nil||seenNative[stateID]{return nil,ficustody.ErrAccountingAccess}
   seenNative[stateID]=true
   g.Roots=append(g.Roots,stateID)
  }
  if entry.ProcessingHeadroomBytes!=0{g.ProcessingRoots=append(g.ProcessingRoots,id)}
  sender.Roots=append(sender.Roots,id)
 }
 var out []ficustody.AccountingGrant
 for _,role:=range roles{
  g:=grants[role];if len(g.Roots)==0{return nil,ficustody.ErrAccountingAccess}
  out=append(out,*g)
 }
 return out,nil
}
