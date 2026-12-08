// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build freebsd

package transportreceiver

import(
 "errors"
 "fmt"
 "io"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

func validateGenerationRecoveryPolicy(c Config)error{
 if c.GenerationRecoveryMaxMembers==0&&c.GenerationRecoveryMaxCanonicalBytes==0&&c.GenerationRecoveryMaxTransferBytes==0{return nil}
 if !c.GenerationEnabled||c.GenerationRecoveryMaxMembers<2||c.GenerationRecoveryMaxMembers>transportgeneration.MaxRecoverySessionMembers||
 c.GenerationRecoveryMaxCanonicalBytes==0||c.GenerationRecoveryMaxTransferBytes==0||
 c.GenerationRecoveryMaxCanonicalBytes>1<<63-1||c.GenerationRecoveryMaxTransferBytes>1<<63-1{return errors.New("FI generation recovery requires generation transport and all bounded session limits")}
 return nil
}

func generationConnectionResult(generation GenerationReceiveResult)Result{
 return Result{
			CustodyDisposition: CustodyDisposition(
				generation.Custody.Disposition,
			),
			Generation:                true,
			GenerationAcknowledgement: generation.Acknowledgement.Outcome,
			GenerationArtifactCount:   generation.Recorder.Receipt.Descriptor.ArtifactCount,
			GenerationBatchCount:      generation.Recorder.Receipt.BatchCount,
			GenerationCanonicalBytes:  generation.Recorder.Receipt.Descriptor.CanonicalBytes,
			GenerationDataBytes:       generation.Recorder.Receipt.DataBytes,
			GenerationEncodedBytes:    generation.Recorder.Receipt.Descriptor.EncodedDataBytes,
			GenerationID:              generation.Recorder.Receipt.Descriptor.GenerationID,
			GenerationRecordCount:     generation.Recorder.Receipt.RecordCount,
			GenerationReadyWarning:    generation.ReadyWarning,
			GenerationRecordedState: string(
				generation.Recorder.Disposition,
			),
			GenerationTransferSHA256: generation.Custody.Transfer.TransferSHA256,
			SourceID:                 generation.Recorder.Receipt.Descriptor.SourceID,
		}
}

// Negotiate an exact prefix of one authenticated source. The envelope is
// only admission; every original generation retains its ordinary durable
// transaction and ACK. A disconnect preserves the recorded prefix.
func receiveAuthenticatedGenerationSession(reader io.Reader,writer io.Writer,c Config,now time.Time)(Result,error){
 var out Result
 o,err:=transportgeneration.ReadRecoverySessionOffer(reader)
 if err!=nil{return out,err}
 if o.SourceID!=c.Source.SourceID{return out,errors.New("FI recovery session source mismatch")}
 if err:=validateGenerationRecoveryPolicy(c);err!=nil{return out,err}
 limit:=c.GenerationRecoveryMaxMembers
 if !c.GenerationEnabled{limit=0}
 for i,m:=range o.Members{
  if m.Descriptor.CanonicalBytes>c.GenerationMaxCanonicalBytes||m.Descriptor.EncodedDataBytes>c.GenerationMaxEncodedBytes{
   if i<limit{limit=i};break
  }
 }
 d,err:=transportgeneration.SelectRecoverySessionPrefix(o,limit,c.GenerationRecoveryMaxCanonicalBytes,c.GenerationRecoveryMaxTransferBytes)
 if err!=nil{return out,err}
 if err:=transportgeneration.WriteRecoverySessionDecision(writer,d);err!=nil{return out,err}
 if d.AcceptedMembers==0{out.GenerationSessionRejected=true;return out,nil}
 for i,want:=range o.Members[:d.AcceptedMembers]{
  actual,err:=transportgeneration.ReadOffer(reader)
  if err!=nil{return out,fmt.Errorf("FI recovery member %d: %w",i,err)}
  if actual!=want{return out,errors.New("FI recovery member differs from negotiated offer")}
  // Refresh signing validation time for each member, but preserve the
  // connection-local authenticated trust snapshot and lifecycle locks.
  current:=time.Now()
  if current.Before(now){current=now}
  g,err:=receiveOfferedGeneration(reader,writer,generationReceiveConfigFromListener(c,current),actual)
  if err!=nil{return out,fmt.Errorf("FI recovery member %d: %w",i,err)}
  out.GenerationSessionResults=append(out.GenerationSessionResults,generationConnectionResult(g))
 }
 return out,nil
}
