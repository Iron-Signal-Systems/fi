// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportgeneration

import(
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "strings"
)

const(
 RecoverySessionOfferMagic="FIGR0001"
 RecoverySessionDecisionMagic="FIGS0001"
 RecoverySessionVersion="fi-generation-recovery-session/1"
 // Protocol bound, not a default operational batch size. Receiver policy
 // may admit a smaller oldest prefix using both byte and member limits.
 MaxRecoverySessionMembers=32
)

type RecoverySessionOffer struct{
 Version string `json:"version"`
 SourceID string `json:"source_id"`
 Members []Offer `json:"members"`
}
type RecoverySessionDecision struct{
 Version string `json:"version"`
 OfferSHA256 string `json:"offer_sha256"`
 AcceptedMembers int `json:"accepted_members"`
 Reason string `json:"reason,omitempty"`
}

// Bounds counts canonical and complete FIGT wire bytes, never just
// compressed payload bytes. Every member remains its original offer.
func(o RecoverySessionOffer) Bounds()(canonical,transfer uint64,err error){
 if o.Version!=RecoverySessionVersion||len(o.Members)<2||len(o.Members)>MaxRecoverySessionMembers{return 0,0,errors.New("FI recovery session membership bounds")}
 if err:=validateTextIdentity("source ID",o.SourceID);err!=nil{return 0,0,err}
 seen:=map[string]bool{}
 for _,m:=range o.Members{
  if err:=m.Validate();err!=nil{return 0,0,err}
  key:=strings.ToLower(m.Descriptor.GenerationID)
  if m.Descriptor.SourceID!=o.SourceID||seen[key]{return 0,0,errors.New("FI recovery session foreign or duplicate generation")}
  seen[key]=true
  n:=uint64(transferHeaderBytes)+m.MetadataBytes+m.Descriptor.EncodedDataBytes
  if m.Descriptor.CanonicalBytes>maxGenerationStreamingBytes-canonical||n>maxGenerationStreamingBytes-transfer{return 0,0,errors.New("FI recovery session byte overflow")}
  canonical+=m.Descriptor.CanonicalBytes
  transfer+=n
 }
 return canonical,transfer,nil
}
func(o RecoverySessionOffer) Digest()(string,error){
 if _,_,err:=o.Bounds();err!=nil{return "",err}
 raw,err:=json.Marshal(o)
 if err!=nil{return "",err}
 if len(raw)>maxProtocolJSONBytes{return "",errors.New("FI recovery session offer too large")}
 sum:=sha256.Sum256(raw)
 return hex.EncodeToString(sum[:]),nil
}

// SelectRecoverySessionPrefix is receiver policy admission, not custody
// acceptance. Zero means no bulk session; exactly one is never a session.
// Every admitted generation still needs its own FIGD/FIGA transaction.
func SelectRecoverySessionPrefix(o RecoverySessionOffer,maxMembers int,maxCanonical,maxTransfer uint64)(RecoverySessionDecision,error){
 digest,err:=o.Digest()
 if err!=nil{return RecoverySessionDecision{},err}
 if maxMembers<0||maxMembers>MaxRecoverySessionMembers{return RecoverySessionDecision{},errors.New("FI recovery session policy member limit")}
 d:=RecoverySessionDecision{Version:RecoverySessionVersion,OfferSHA256:digest}
 var canonical,transfer uint64
 for _,m:=range o.Members{
  n:=uint64(transferHeaderBytes)+m.MetadataBytes+m.Descriptor.EncodedDataBytes
  if d.AcceptedMembers>=maxMembers||m.Descriptor.CanonicalBytes>maxCanonical-canonical||n>maxTransfer-transfer{break}
  canonical+=m.Descriptor.CanonicalBytes;transfer+=n;d.AcceptedMembers++
 }
 if d.AcceptedMembers<2{d.AcceptedMembers=0;d.Reason="receiver recovery session limits fit fewer than two generations"}
 return d,nil
}
func(d RecoverySessionDecision) Validate()error{
 if d.Version!=RecoverySessionVersion||d.AcceptedMembers<0||d.AcceptedMembers==1||d.AcceptedMembers>MaxRecoverySessionMembers{return errors.New("FI invalid recovery session decision")}
 if err:=validateSHA256("recovery session offer SHA-256",d.OfferSHA256);err!=nil{return err}
 if d.AcceptedMembers==0{return validateTextIdentity("recovery session rejection reason",d.Reason)}
 if d.Reason!=""{return errors.New("FI accepted recovery session includes rejection")}
 return nil
}
func(d RecoverySessionDecision) Matches(o RecoverySessionOffer)error{
 if err:=d.Validate();err!=nil{return err}
 digest,err:=o.Digest()
 if err!=nil{return err}
 if d.OfferSHA256!=digest||d.AcceptedMembers>len(o.Members){return errors.New("FI recovery session decision differs from offered prefix")}
 return nil
}
func WriteRecoverySessionOffer(w io.Writer,o RecoverySessionOffer)error{
 if _,err:=o.Digest();err!=nil{return err}
 return writeProtocolJSON(w,RecoverySessionOfferMagic,o)
}
func ReadRecoverySessionOffer(r io.Reader)(RecoverySessionOffer,error){
 var o RecoverySessionOffer
 if err:=readProtocolJSON(r,RecoverySessionOfferMagic,&o);err!=nil{return o,err}
 _,err:=o.Digest();return o,err
}
func WriteRecoverySessionDecision(w io.Writer,d RecoverySessionDecision)error{
 if err:=d.Validate();err!=nil{return err}
 return writeProtocolJSON(w,RecoverySessionDecisionMagic,d)
}
func ReadRecoverySessionDecision(r io.Reader)(RecoverySessionDecision,error){
 var d RecoverySessionDecision
 if err:=readProtocolJSON(r,RecoverySessionDecisionMagic,&d);err!=nil{return d,err}
 return d,d.Validate()
}
