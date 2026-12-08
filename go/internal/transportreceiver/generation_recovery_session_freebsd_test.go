// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build freebsd

package transportreceiver

import(
 "bufio"
 "bytes"
 "context"
 "fmt"
 "os"
 "path/filepath"
 "testing"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

type recoveryReceiverFixture struct{
 config Config
 offer transportgeneration.RecoverySessionOffer
 transactions [][]byte
 transfers []transportgeneration.TransferResult
}

func newRecoveryReceiverFixture(t *testing.T)recoveryReceiverFixture{
 t.Helper()
 const sourceID="iss-fs-01.iss.local"
 root,issuer,leaf,key,crl,source:=newGenerationTransactionTrust(t,sourceID)
 f:=recoveryReceiverFixture{
 config:Config{GenerationEnabled:true,GenerationRecoveryMaxMembers:3,
 GenerationRecoveryMaxCanonicalBytes:192<<20,GenerationRecoveryMaxTransferBytes:192<<20,
 GenerationMaxCanonicalBytes:64<<20,GenerationMaxEncodedBytes:64<<20,GenerationMaxManifestBytes:1<<20,
 GenerationCustodyRoot:t.TempDir(),GenerationRecordedRoot:t.TempDir(),GenerationReadyRoot:t.TempDir(),
 Root:root,BatchIssuer:issuer,BatchCRL:crl,Source:source},
 offer:transportgeneration.RecoverySessionOffer{Version:transportgeneration.RecoverySessionVersion,SourceID:sourceID}}
 for i:=0;i<3;i++{
  frozen:=t.TempDir()
  writeGenerationTransactionBatch(t,frozen,fmt.Sprintf("20260918T180000.000000000Z-%016x",i+1),[]byte(fmt.Sprintf("{\"record\":%d}\n",i+1)),"")
  p,err:=transportgeneration.CreateSealedGeneration(context.Background(),transportgeneration.CreateConfig{
   BatchSigner:key,BatchSigningCertificate:leaf,FrozenDir:frozen,
   GenerationID:fmt.Sprintf("20260918T180500.000000000Z-%016x",i+1),SealedRoot:t.TempDir(),SourceID:sourceID})
  if err!=nil{t.Fatal(err)}
  o,err:=transportgeneration.OfferFromPublished(p);if err!=nil{t.Fatal(err)}
  var wire bytes.Buffer
  if err:=transportgeneration.WriteOffer(&wire,o);err!=nil{t.Fatal(err)}
  tr,err:=transportgeneration.WritePublishedGeneration(&wire,p);if err!=nil{t.Fatal(err)}
  f.offer.Members=append(f.offer.Members,o)
  f.transactions=append(f.transactions,wire.Bytes())
  f.transfers=append(f.transfers,tr)
 }
 return f
}
func(f recoveryReceiverFixture)invoke(t *testing.T,offer transportgeneration.RecoverySessionOffer,tx ...[]byte)(Result,*bytes.Buffer,error){
 t.Helper()
 var in,out bytes.Buffer
 if err:=transportgeneration.WriteRecoverySessionOffer(&in,offer);err!=nil{t.Fatal(err)}
 for _,raw:=range tx{in.Write(raw)}
 result,err:=receiveAuthenticatedApplication(bufio.NewReader(&in),&out,f.config,time.Now())
 return result,&out,err
}
func assertRecoverySessionDecision(t *testing.T,out *bytes.Buffer,offer transportgeneration.RecoverySessionOffer,want int){
 t.Helper()
 d,err:=transportgeneration.ReadRecoverySessionDecision(out)
 if err!=nil||d.Matches(offer)!=nil||d.AcceptedMembers!=want{t.Fatal(d,err)}
}
func(f recoveryReceiverFixture)assertMember(t *testing.T,out *bytes.Buffer,i int,outcome string){
 t.Helper()
 d,err:=transportgeneration.ReadDecision(out)
 if err!=nil||!d.Accepted||transportgeneration.DecisionMatchesOffer(d,f.offer.Members[i])!=nil{t.Fatal(d,err)}
 a,err:=transportgeneration.ReadAcknowledgement(out)
 if err!=nil||a.Outcome!=outcome||transportgeneration.AcknowledgementMatches(a,f.transfers[i])!=nil{t.Fatal(a,err)}
}

func TestGenerationRecoverySessionInterruptedThenExactReplay(t *testing.T){
 f:=newRecoveryReceiverFixture(t)
 // One complete generation and a truncated second transfer. The third
 // has no opportunity to cross the recorder boundary.
 truncated:=f.transactions[1][:len(f.transactions[1])-1]
 r,out,err:=f.invoke(t,f.offer,f.transactions[0],truncated)
 if err==nil||len(r.GenerationSessionResults)!=1{t.Fatal(r,err)}
 assertRecoverySessionDecision(t,out,f.offer,3)
 f.assertMember(t,out,0,transportgeneration.AcknowledgementOutcomeRecorded)
 d,err:=transportgeneration.ReadDecision(out)
 if err!=nil||!d.Accepted||out.Len()!=0{t.Fatal("truncated member acknowledged",d,err)}
 assertGenerationReadyCount(t,f.config.GenerationReadyRoot,f.offer.SourceID,1)
 // Simulate loss of the first ACK too: exact retry must not duplicate
 // custody or READY state and must finish all three original identities.
 r,out,err=f.invoke(t,f.offer,f.transactions...)
 if err!=nil||len(r.GenerationSessionResults)!=3{t.Fatal(r,err)}
 assertRecoverySessionDecision(t,out,f.offer,3)
 f.assertMember(t,out,0,transportgeneration.AcknowledgementOutcomeAlreadyRecorded)
 for i:=1;i<3;i++{f.assertMember(t,out,i,transportgeneration.AcknowledgementOutcomeRecorded)}
 if out.Len()!=0{t.Fatal("trailing response")}
 assertGenerationReadyCount(t,f.config.GenerationReadyRoot,f.offer.SourceID,3)
}

func TestGenerationRecoverySessionRejectsSubstitutionAndDisabledPolicy(t *testing.T){
 f:=newRecoveryReceiverFixture(t)
 r,out,err:=f.invoke(t,f.offer,f.transactions[1])
 if err==nil||len(r.GenerationSessionResults)!=0{t.Fatal(r,err)}
 assertRecoverySessionDecision(t,out,f.offer,3)
 if out.Len()!=0{t.Fatal("substituted member admitted")}
 assertGenerationTransactionDirectoryEmpty(t,f.config.GenerationCustodyRoot)
 assertGenerationTransactionRecorderRootEmpty(t,f.config.GenerationRecordedRoot)
 f.config.GenerationRecoveryMaxMembers=0
 f.config.GenerationRecoveryMaxCanonicalBytes=0
 f.config.GenerationRecoveryMaxTransferBytes=0
 r,out,err=f.invoke(t,f.offer)
 if err!=nil||!r.GenerationSessionRejected{t.Fatal(r,err)}
 assertRecoverySessionDecision(t,out,f.offer,0)
 if out.Len()!=0{t.Fatal("disabled policy returned member ACK")}
 // Ordinary generation transport still operates without bulk support.
 var single bytes.Buffer
 r,err=receiveAuthenticatedApplication(bufio.NewReader(bytes.NewReader(f.transactions[0])),&single,f.config,time.Now())
 if err!=nil||!r.Generation||len(r.GenerationSessionResults)!=0{t.Fatal(r,err)}
 f.assertMember(t,&single,0,transportgeneration.AcknowledgementOutcomeRecorded)
}

func TestGenerationRecoverySessionLimitsAndForeignSource(t *testing.T){
 f:=newRecoveryReceiverFixture(t)
 f.config.GenerationRecoveryMaxMembers=2
 r,out,err:=f.invoke(t,f.offer,f.transactions[:2]...)
 if err!=nil||len(r.GenerationSessionResults)!=2{t.Fatal(r,err)}
 assertRecoverySessionDecision(t,out,f.offer,2)
 for i:=0;i<2;i++{f.assertMember(t,out,i,transportgeneration.AcknowledgementOutcomeRecorded)}
 assertGenerationReadyCount(t,f.config.GenerationReadyRoot,f.offer.SourceID,2)
 f.config.Source.SourceID="other.example"
 r,out,err=f.invoke(t,f.offer)
 if err==nil||out.Len()!=0||len(r.GenerationSessionResults)!=0{t.Fatal(r,err)}
 entries,err:=os.ReadDir(filepath.Join(f.config.GenerationReadyRoot,f.offer.SourceID))
 if err!=nil||len(entries)!=2{t.Fatal(entries,err)}
}
