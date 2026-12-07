// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

// Select the verified pool portion from the SAME full startup ledger,
// never from a second native measurement or from the client request.
func sharedSpilloverStartupGrants(c StartupConfig,roots []ficustody.BoundedRootWitness,principals map[string]string,inventory []ficustody.AccountedRoot)([]ficustody.AccountingGrant,error){
 if !c.SharedSpillover{return nil,ficustody.ErrAccountingAccess}
 var poolID string
 for _,w:=range roots{if w.Spec==c.Placement.SenderPool{poolID=strings.ToLower(w.Identity.FinalPath)}}
 if poolID==""{return nil,ficustody.ErrAccountingAccess}
 var pool []ficustody.AccountedRoot
 seen:=map[string]bool{}
 for _,r:=range inventory{
  if seen[r.ID]||r.ID==""{return nil,ficustody.ErrAccountingAccess}
  seen[r.ID]=true
  if r.SharedPoolID!=""{
   if r.SharedPoolID!=poolID{return nil,ficustody.ErrAccountingAccess}
   pool=append(pool,r)
  }else if r.ID==poolID||strings.HasPrefix(r.ID,poolID+"\\"){return nil,ficustody.ErrAccountingAccess}
 }
 return sharedSpilloverGrants(c,roots,principals,pool)
}
