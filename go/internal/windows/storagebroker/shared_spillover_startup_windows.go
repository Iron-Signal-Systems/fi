// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "strings"
 "fmt"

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


// Keep compression and receipt workspace inside the configured hard
// pool size. One maximum generation plus its signed metadata must fit;
// each alternate lane may have one rollover and one delivery in flight.
// The receipt ceiling matches the existing sender transaction format.
func sharedPoolDrainWorkspace(c StartupConfig)(receipts,compression uint64,err error){
 const receiptCeiling=uint64(8<<20)
 const signedMetadataCeiling=uint64(1<<20)
 lanes:=uint64(len(c.Placement.Lanes))
 if lanes==0||lanes>^uint64(0)/(2*receiptCeiling)||c.MaxGenerationBytes==0||c.MaxGenerationBytes>^uint64(0)-signedMetadataCeiling{return 0,0,ficustody.ErrAccountingAccess}
 receipts=lanes*2*receiptCeiling
 compression=c.MaxGenerationBytes+signedMetadataCeiling
 limit:=c.Placement.SenderPool.MaxBytes
 if receipts>=limit||compression>=limit-receipts{return 0,0,fmt.Errorf("FI configured sender pool cannot contain drain workspace within its existing hard limit: %w",ficustody.ErrAccountingAccess)}
 return receipts,compression,nil
}

func applySharedPoolDrainWorkspace(c StartupConfig,roots []ficustody.BoundedRootWitness,inventory []ficustody.AccountedRoot)error{
 receipts,compression,err:=sharedPoolDrainWorkspace(c)
 if err!=nil{return err}
 var poolID string
 for _,w:=range roots{if w.Spec==c.Placement.SenderPool{poolID=strings.ToLower(w.Identity.FinalPath)}}
 if poolID==""{return ficustody.ErrAccountingAccess}
 count:=0
 for i:=range inventory{
  r:=&inventory[i]
  if r.SharedPoolID!=poolID{continue}
  if r.TransactionHeadroomBytes!=0||r.ProcessingHeadroomBytes!=0||r.LimitBytes!=c.Placement.SenderPool.MaxBytes{return ficustody.ErrAccountingAccess}
  if r.ID!=poolID{continue}
  count++
  r.TransactionHeadroomBytes=receipts
  r.ProcessingHeadroomBytes=compression
 }
 if count!=1{return ficustody.ErrAccountingAccess}
 return nil
}


// ValidateSharedPoolDrainWorkspace allows fresh installation to reject
// an impossible approved pool before any service is started.
func ValidateSharedPoolDrainWorkspace(c StartupConfig)error{
 if !c.SharedSpillover{return nil}
 _,_,err:=sharedPoolDrainWorkspace(c)
 return err
}
