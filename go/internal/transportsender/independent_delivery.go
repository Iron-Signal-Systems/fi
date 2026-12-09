// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/transportencoding"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

const independentDeliveryVersion="fi-independent-sender-delivery/1"
type independentDelivery struct {
 Version string
 ClaimSHA256 string
 Transfer transportgeneration.TransferResult
 Acknowledgement transportgeneration.Acknowledgement
}

// Independent claim custody never uses the producer's legacy rollover.
// Validate decoded canonical artifacts against the exact immutable claim,
// including every manifest byte, with no alternate generation ID on replay.
func verifyIndependentSealedMembership(ctx context.Context,c IndependentClaim,p transportgeneration.PublishedGeneration)error{
 if err:=c.validate();err!=nil{return err}
 d:=p.Signed.Descriptor
 if d.SourceID!=c.SourceID||d.GenerationID!=c.GenerationID||d.ArtifactCount!=uint64(2*len(c.Members)){
  return errors.New("FI independent signed generation differs from claim identity")
 }
 type fact struct{digest string;bytes int64}
 expected:=map[string]fact{}
 for _,m:=range c.Members{
  expected["batch-"+m.BatchID+".manifest.json"]=fact{m.ManifestSHA256,0}
  expected["batch-"+m.BatchID+".jsonl"]=fact{m.DataSHA256,m.DataBytes}
 }
 f,err:=openIndependentSnapshotFile(p.PayloadPath)
 if err!=nil{return err}
 defer f.Close()
 decoder,err:=transportencoding.NewZstdDecoder(f)
 if err!=nil{return err}
 defer decoder.Close()
 canonicalHash:=sha256.New()
 limited:=&io.LimitedReader{R:decoder,N:int64(d.CanonicalBytes)+1}
 canonical:=io.TeeReader(limited,canonicalHash)
 count,err:=transportgeneration.ReadCanonicalArtifacts(canonical,d,func(name string,r io.Reader)error{
  if err:=ctx.Err();err!=nil{return err}
  want,ok:=expected[name]
  if !ok{return fmt.Errorf("unexpected claim artifact %q",name)}
  hash:=sha256.New()
  n,err:=io.Copy(hash,r)
  if err!=nil{return err}
  if (want.bytes!=0&&n!=want.bytes)||n<=0||hex.EncodeToString(hash.Sum(nil))!=want.digest{
   return fmt.Errorf("sealed FI claim artifact %q differs from exact membership",name)
  }
  delete(expected,name)
  return nil
 })
 if err!=nil{return err}
 var tail [1]byte
 n,end:=canonical.Read(tail[:])
 if n!=0||end!=io.EOF||limited.N!=1||len(expected)!=0||count!=d.SourceBytes||
  hex.EncodeToString(canonicalHash.Sum(nil))!=d.CanonicalSHA256{
  return errors.New("sealed independent claim canonical facts do not match signed descriptor")
 }
 return nil
}

// SealIndependentClaim uses the existing canonical format, signature and
// source ID. The claim remains active until durable acknowledgement and
// exact original-member retirement are complete.
func SealIndependentClaim(ctx context.Context,source,root string,config GenerationSealConfig)(TransportGeneration,error){
 if ctx==nil||config.MaxCanonicalBytes==0||config.MaxEncodedBytes==0{
  return TransportGeneration{},errors.New("independent claim sealing requires configured limits")
 }
 if err:=rejectNativeActiveInventory(independentClaimDir(root));err!=nil{return TransportGeneration{},err}
 c,snapshot,err:=RecoverIndependentClaimSnapshot(ctx,source,root,config.SourceID)
 if err!=nil{return TransportGeneration{},err}
 published,err:=transportgeneration.CreateSealedGeneration(ctx,transportgeneration.CreateConfig{
  BatchSigner:config.BatchSigner,BatchSigningCertificate:config.BatchSigningCertificate,
  FrozenDir:snapshot,GenerationID:c.GenerationID,SourceID:c.SourceID,
  SealedRoot:filepath.Join(independentClaimDir(root),"sealed"),
  MaxCanonicalBytes:config.MaxCanonicalBytes,MaxEncodedBytes:config.MaxEncodedBytes,
 })
 if err!=nil{return TransportGeneration{},err}
 if err:=verifyIndependentSealedMembership(ctx,c,published);err!=nil{return TransportGeneration{},err}
 return TransportGeneration{GenerationID:c.GenerationID,GenerationDir:published.DirectoryPath,Published:published},nil
}

func independentClaimDigest(c IndependentClaim)(string,error){
 if err:=c.validate();err!=nil{return "",err}
 raw,err:=json.Marshal(c)
 if err!=nil{return "",err}
 digest:=sha256.Sum256(raw)
 return hex.EncodeToString(digest[:]),nil
}
func validateIndependentDelivery(c IndependentClaim,d independentDelivery)error{
 digest,err:=independentClaimDigest(c)
 if err!=nil{return err}
 if d.Version!=independentDeliveryVersion||d.ClaimSHA256!=digest||
  d.Transfer.Descriptor.SourceID!=c.SourceID||d.Transfer.Descriptor.GenerationID!=c.GenerationID||
  d.Transfer.Descriptor.ArtifactCount!=uint64(2*len(c.Members)){
  return errors.New("independent delivery receipt claim identity mismatch")
 }
 if err:=validateGenerationTransferResult(d.Transfer);err!=nil{return err}
 return transportgeneration.AcknowledgementMatches(d.Acknowledgement,d.Transfer)
}
func readIndependentDelivery(dir string,c IndependentClaim)(independentDelivery,error){
 f,err:=openIndependentSnapshotFile(filepath.Join(dir,"acknowledgement.json"))
 if err!=nil{return independentDelivery{},err}
 const max=1024*1024
 raw,readErr:=io.ReadAll(io.LimitReader(f,max+1))
 if err:=errors.Join(readErr,f.Close());err!=nil{return independentDelivery{},err}
 if len(raw)>max{return independentDelivery{},errors.New("FI independent delivery receipt exceeds bound")}
 dec:=json.NewDecoder(strings.NewReader(string(raw)));dec.DisallowUnknownFields()
 var d independentDelivery
 if err:=dec.Decode(&d);err!=nil{return d,err}
 var extra any
 if err:=dec.Decode(&extra);err!=io.EOF{return d,errors.New("FI independent delivery receipt contains trailing data")}
 return d,validateIndependentDelivery(c,d)
}
func persistIndependentDelivery(dir string,c IndependentClaim,d independentDelivery)error{
 return persistIndependentDeliveryAccounted(dir,c,d,nil)
}
func persistIndependentDeliveryAccounted(dir string,c IndependentClaim,d independentDelivery,a *IndependentWorkingAccounting)error{
 if err:=validateIndependentDelivery(c,d);err!=nil{return err}
 if prior,err:=readIndependentDelivery(dir,c);err==nil{
  if prior!=d{return errors.New("FI independent delivery receipt conflict")}
  return nil
 }else if !errors.Is(err,os.ErrNotExist){return err}
 raw,err:=json.Marshal(d)
 if err!=nil{return err}
 if len(raw)>1<<20{return errors.New("FI independent delivery receipt exceeds bound")}
 if a!=nil{return persistAccountedSenderReceipt(dir,"acknowledgement.json",".acknowledgement-open-",raw,a)}
 f,err:=os.CreateTemp(dir,".acknowledgement-open-")
 if err!=nil{return err}
 n,err:=f.Write(raw)
 if err!=nil||n!=len(raw){_ =f.Close();return errors.Join(err,io.ErrShortWrite)}
 if err:=errors.Join(f.Sync(),f.Close());err!=nil{return err}
 // The Windows native durable rename is the same used for existing
 // transport generation publication; here it promotes a regular file.
 return publishGenerationDirectory(f.Name(),filepath.Join(dir,"acknowledgement.json"))
}

// DeliverIndependentClaim sends the existing signed object, then commits an
// exact local acknowledgement receipt. It intentionally retains both the
// original producer files and sender custody. Source retirement is a distinct
// next step and never follows an offer, TLS success or an incomplete ACK.
func DeliverIndependentClaim(ctx context.Context,root string,g TransportGeneration,stream io.ReadWriter)(GenerationTransportTransactionResult,error){
 if ctx==nil{return GenerationTransportTransactionResult{},errors.New("FI delivery context required")}
 if err:=ctx.Err();err!=nil{return GenerationTransportTransactionResult{},err}
 dir:=independentClaimDir(root)
 c,err:=loadIndependentClaimIntent(dir)
 if err!=nil{return GenerationTransportTransactionResult{},err}
 want:=filepath.Join(dir,"sealed","generation-"+c.GenerationID)
 // Use actual directory identity rather than spelling.
 expectedInfo,err:=os.Lstat(want)
 if err!=nil{return GenerationTransportTransactionResult{},err}
 actualInfo,err:=os.Lstat(g.GenerationDir)
 if err!=nil||!os.SameFile(expectedInfo,actualInfo)||!actualInfo.IsDir()||actualInfo.Mode()&os.ModeSymlink!=0{
  return GenerationTransportTransactionResult{},errors.New("FI delivery outside exact sealed claim")
 }
 if prior,err:=readIndependentDelivery(dir,c);err==nil{
  // Recovery must bind the durable ACK to the exact still-present
  // signed bytes. No new transport or generation identity is needed.
  transfer,err:=transportgeneration.WritePublishedGeneration(io.Discard,g.Published)
  if err!=nil{return GenerationTransportTransactionResult{},err}
  if transfer!=prior.Transfer{return GenerationTransportTransactionResult{},errors.New("FI delivery receipt no longer matches sealed object")}
  return GenerationTransportTransactionResult{Transfer:prior.Transfer,Acknowledgement:prior.Acknowledgement},nil
 }else if !errors.Is(err,os.ErrNotExist){return GenerationTransportTransactionResult{},err}
 if err:=verifyIndependentSealedMembership(ctx,c,g.Published);err!=nil{return GenerationTransportTransactionResult{},err}
 result,err:=sendGenerationVerified(stream,g)
 if err!=nil{return result,err}
 digest,err:=independentClaimDigest(c)
 if err!=nil{return result,err}
 receipt:=independentDelivery{Version:independentDeliveryVersion,ClaimSHA256:digest,Transfer:result.Transfer,Acknowledgement:result.Acknowledgement}
 if err:=persistIndependentDelivery(dir,c,receipt);err!=nil{return result,err}
 return result,nil
}
