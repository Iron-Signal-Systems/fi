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
 if c.BoundedStorage.SharedSpillover{
  if _,_,err:=SharedPoolDrainWorkspace(p,c.Sender.GenerationMaxEncodedBytes);err!=nil{return err}
 }
 if c.Spool.MaxRecordBytes<=0||c.Spool.TargetBatchBytes<=0{return errors.New("FI producer capacity requires positive spool bounds")}
 maxRecord:=uint64(c.Spool.MaxRecordBytes)
 streaming:=uint64(c.ProducerResources.Publication.StreamingTargetBatchBytes)
 if maxRecord>streaming{streaming=maxRecord}
 // Existing spool batch capacity contract: private and published
 // artifacts can coexist, with one MiB manifest plus a byte per copy.
 const batchOverhead=2*(1<<20)+2
 if streaming>(^uint64(0)-batchOverhead)/2{return errors.New("FI producer spool peak overflows")}
 peak:=2*streaming+batchOverhead
 baselineData:=max(maxRecord,uint64(c.Spool.TargetBatchBytes))
 if baselineData>(^uint64(0)-batchOverhead)/2{return errors.New("FI baseline spool peak overflows")}
 baselinePeak:=2*baselineData+batchOverhead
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
  ordinary:=entry.LimitBytes-entry.ProcessingHeadroomBytes
  requiredPeak:=peak
  if entry.Lane.Producer.ID==ficustody.ServerProducer||entry.Lane.Producer.ID==ficustody.GovernedProducer{requiredPeak=baselinePeak}
  if ordinary<=requiredPeak{return fmt.Errorf("FI %s ordinary allocation cannot admit a maximum producer batch and checkpoint",name)}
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
 if err:=validateDirectPoolBatchEnvelope(data,maximum);err!=nil{return err}
 return nil
}

// Mirror the sender's indivisible partition envelope, including its
// maximum accepted one-MiB manifest, 160-byte batch identity and
// conservative four-byte chunk framing. A data-only comparison can admit
// a configuration in which a valid pair cannot ever be rolled over.
func validateDirectPoolBatchEnvelope(data,maximum uint64)error{
 const manifest=uint64(1<<20)
 const batchName=uint64(len("batch-")+160+len(".manifest.json"))
 const dataName=uint64(len("batch-")+160+len(".jsonl"))
 bound:=func(size,name uint64)(uint64,error){
  overhead:=name+32+4*(size/(1<<20)+1)
  if size>^uint64(0)-overhead{return 0,errors.New("FI sender artifact envelope overflows")}
  return size+overhead,nil
 }
 d,err:=bound(data,dataName);if err!=nil{return err}
 m,err:=bound(manifest,batchName);if err!=nil{return err}
 if maximum<=128||d>^uint64(0)-m||d+m>maximum-maximum/64-64{
  return fmt.Errorf("FI sender generation ceiling %d cannot admit an indivisible maximum spool batch (%d data bytes plus manifest and framing)",maximum,data)
 }
 return nil
}


// SharedPoolDrainWorkspace is the single read-only feasibility calculation
// used before native custody creation and again at authority startup.
// Reserve one maximum encoded generation plus signed metadata, and two
// bounded receipt transactions per alternate lane, within the existing
// configured pool limit. The remaining ordinary allowance must be nonzero.
func SharedPoolDrainWorkspace(p ficustody.BoundedPlacement,maximum uint64)(receipts,compression uint64,err error){
 const receiptCeiling=uint64(8<<20)
 const signedMetadataCeiling=uint64(1<<20)
 lanes:=uint64(len(p.Lanes))
 if lanes==0||lanes>^uint64(0)/(2*receiptCeiling)||maximum==0||maximum>^uint64(0)-signedMetadataCeiling{return 0,0,ficustody.ErrAccountingAccess}
 receipts=lanes*2*receiptCeiling
 compression=maximum+signedMetadataCeiling
 limit:=p.SenderPool.MaxBytes
 if receipts>=limit||compression>=limit-receipts{return 0,0,fmt.Errorf("FI configured sender pool cannot contain drain workspace within its existing hard limit: %w",ficustody.ErrAccountingAccess)}
 return receipts,compression,nil
}
