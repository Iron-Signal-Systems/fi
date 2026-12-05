// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package config

import (
 "errors"
 "fmt"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

// ValidateIndependentCapacityForPlacement is the shared read-only admission
// gate for native fresh-install discovery and every runtime. Validate the
// shared producer limit and current per-volume transaction allowances. Do not use
// the old physical root limit to admit a producer.
// These are minimum transaction feasibility checks, not a promise that
// a particular workload fits or that its outage window is sufficient.
func ValidateIndependentCapacityForPlacement(c Config,p ficustody.BoundedPlacement)error{
 plan,err:=c.BoundedStorage.ProducerCapacityPlan(p)
 if err!=nil{return err}
 if err:=ResolvePublicationSettings(&c);err!=nil{return err}
 if c.Spool.MaxRecordBytes<=0||c.Spool.TargetBatchBytes<=0{return errors.New("FI producer capacity requires positive spool bounds")}
 maxRecord:=uint64(c.Spool.MaxRecordBytes)
 streaming:=uint64(c.ProducerResources.Publication.StreamingTargetBatchBytes)
 if maxRecord>streaming{streaming=maxRecord}
 // Existing spool batch capacity contract: private and published
 // artifacts can coexist, with one MiB manifest plus a byte per copy.
 const batchOverhead=2*(1<<20)+2
 if streaming>(^uint64(0)-batchOverhead)/2{return errors.New("FI producer spool peak overflows")}
 peak:=2*streaming+batchOverhead
 // Direct pool receipts are admitted against the containing volume's
 // metadata domain. No part of the producer budget is reserved for them.
 const receiptOperationBound=8<<20
 for _,root:=range p.Working{
  if root.MaxBytes<receiptOperationBound{return fmt.Errorf("FI %s volume metadata cannot admit one bounded sender transaction",root.Drive)}
 }
 // Security's processor reserves three 8 MiB processing objects and
 // 4 MiB framing before it can admit a source group.
 const securityMetadata=28<<20
 for _,entry:=range plan{
  name:=fmt.Sprintf("%s on %s:",entry.Lane.Producer.ID,entry.Lane.Drive)
  policy,err:=c.BoundedStorage.ProducerCapacity.For(entry.Lane.Producer.ID)
  if err!=nil{return err}
  ordinary:=entry.LimitBytes-policy.ProcessingHeadroomBytes
  if ordinary<=peak{return fmt.Errorf("FI %s ordinary allocation cannot admit a maximum streaming batch and checkpoint",name)}
  if entry.Lane.Producer.ID==ficustody.SecurityProducer&&entry.ProcessingHeadroomBytes<=securityMetadata{return fmt.Errorf("FI %s Security protected processing allocation must exceed %d",name,securityMetadata)}
 }
 // The largest indivisible spool data artifact must fit in the direct
 // sender's canonical envelope; preserve framing and metadata margin.
 data:=uint64(c.Spool.TargetBatchBytes)
 if maxRecord>data{data=maxRecord}
 const poolMetadata=1<<20
 maximum:=c.Sender.GenerationMaxEncodedBytes
 if p.SenderPool.MaxBytes<=poolMetadata{return errors.New("FI sender pool cannot admit signed generation metadata")}
 if maximum>p.SenderPool.MaxBytes-poolMetadata{maximum=p.SenderPool.MaxBytes-poolMetadata}
 if maximum<=128||data>=maximum-maximum/64-64{return errors.New("FI sender generation ceiling cannot admit an indivisible maximum spool batch")}
 return nil
}
