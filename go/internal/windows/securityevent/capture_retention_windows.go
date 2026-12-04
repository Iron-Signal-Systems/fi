// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package securityevent

import (
 "crypto/sha256"
 "context"
 "path/filepath"
 "strconv"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "os"
 "reflect"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/securitycapture"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

const securityRetentionReceiptVersion="fi-security-checkpoint-retention/1"

type SecurityRetentionSegment struct{
 Sequence uint64
 RawSHA256 string
 SourceMatchingEvents,SelectedEvents,IgnoredEvents int
}

// SecurityRetentionReceipt retains only source identity, counts, checkpoint
// boundaries and exact spool membership, not raw XML or prepared events.
// It is a producer checkpoint fact, not proof of complete raw conservation,
// sender custody, or authorization to delete anything.
type SecurityRetentionReceipt struct{
 Version,AnchorSHA256 string
 Before,After securitycapture.Cursor
 Segments []SecurityRetentionSegment
 Members []spool.ReleasedBatch
 SHA256 string
}

func (p *CaptureProcessor) retentionPath(sequence uint64)string{
 return fmt.Sprintf("%s.retention-%020d.json",p.path,sequence)
}

func securityRetentionDigest(r SecurityRetentionReceipt)(string,error){
 r.SHA256=""
 raw,err:=json.Marshal(r)
 if err!=nil{return "",err}
 d:=sha256.Sum256(raw)
 return hex.EncodeToString(d[:]),nil
}

func validSecurityRetentionHash(s string)bool{
 raw,err:=hex.DecodeString(s)
 return err==nil&&len(raw)==32&&strings.ToLower(s)==s
}

func validateSecurityRetentionReceipt(r SecurityRetentionReceipt,anchor string)error{
 if r.Version!=securityRetentionReceiptVersion||!validSecurityRetentionHash(anchor)||r.AnchorSHA256!=anchor||
  !validSecurityRetentionHash(r.Before.SHA256)||!validSecurityRetentionHash(r.After.SHA256)||
  r.After.Sequence<=r.Before.Sequence||r.After.Sequence-r.Before.Sequence!=uint64(len(r.Segments))||
  len(r.Segments)==0||len(r.Segments)>maxCapturedGroupSegments||r.After.RecordID<=r.Before.RecordID||
  r.After.Bytes<=r.Before.Bytes||r.After.Records<=r.Before.Records||r.After.BookmarkXML==""||
  len(r.Members)==0||len(r.Members)>spool.MaxCheckpointReleaseMembers{
  return errors.New("FI Security retention checkpoint identity invalid")
 }
 var total,selected uint64
 for i,s:=range r.Segments{
  if s.Sequence!=r.Before.Sequence+uint64(i)+1||!validSecurityRetentionHash(s.RawSHA256)||
   s.SourceMatchingEvents<=0||s.SourceMatchingEvents>securitycapture.MaxEvents||
   s.SelectedEvents<0||s.IgnoredEvents<0||s.SelectedEvents>s.SourceMatchingEvents||
   s.IgnoredEvents!=s.SourceMatchingEvents-s.SelectedEvents{
   return errors.New("FI Security retention segment counts or identity differ")
  }
  total+=uint64(s.SourceMatchingEvents)
  selected+=uint64(s.SelectedEvents)
 }
 if total!=r.After.Records-r.Before.Records||r.Segments[len(r.Segments)-1].RawSHA256!=r.After.SHA256{
  return errors.New("FI Security retention source interval differs")
 }
 seen:=map[string]bool{}
 var published uint64
 for _,m:=range r.Members{
  ref,err:=spool.ReleasedBatchReference("batch-"+m.BatchID+".manifest.json",m.ManifestSHA256,m.DataSHA256,m.RecordCount)
  key:=strings.ToLower(m.BatchID)
  if err!=nil||ref!=m||seen[key]||uint64(m.RecordCount)>^uint64(0)-published{
   return errors.New("FI Security retention release membership invalid")
  }
  seen[key]=true
  published+=uint64(m.RecordCount)
 }
 // Existing Security publication includes one coverage record and the
 // selected derived events. Counts do NOT prove ignored XML was exported.
 if published!=selected+1{return errors.New("FI Security retention membership count differs")}
 want,err:=securityRetentionDigest(r)
 if err!=nil||want!=r.SHA256{return errors.New("FI Security retention receipt digest differs")}
 return nil
}

func (p *CaptureProcessor) persistRetentionReceipt(t captureProcessingTransaction)error{
 if !p.verified||p.current!=t.After{return errors.New("FI Security retention receipt requires committed verified checkpoint")}
 r:=SecurityRetentionReceipt{Version:securityRetentionReceiptVersion,AnchorSHA256:t.After.AnchorSHA256,
  Before:t.Before.Cursor,After:t.After.Cursor,Members:append([]spool.ReleasedBatch(nil),t.Members...)}
 appendSegment:=func(v PreparedSecuritySegment){
  r.Segments=append(r.Segments,SecurityRetentionSegment{Sequence:v.Sequence,RawSHA256:v.RawSHA256,
   SourceMatchingEvents:v.SourceMatchingEvents,SelectedEvents:len(v.Selected),IgnoredEvents:v.IgnoredEvents})
 }
 if t.GroupSegments!=0{
  v,err:=p.loadGroupStage()
  if err!=nil{return err}
  if v.Before!=r.Before||v.After!=r.After{return errors.New("FI Security retention source boundaries differ")}
  for _,segment:=range v.Segments{appendSegment(segment)}
 }else{
  v,err:=p.loadStage()
  if err!=nil{return err}
  appendSegment(v.Prepared)
 }
 var err error
 r.SHA256,err=securityRetentionDigest(r)
 if err!=nil{return err}
 if err:=validateSecurityRetentionReceipt(r,p.store.InitialCursor().SHA256);err!=nil{return err}
 path:=p.retentionPath(r.After.Sequence)
 var prior SecurityRetentionReceipt
 if err:=readCaptureProcessing(path,&prior);err==nil{
  if !reflect.DeepEqual(prior,r){return errors.New("FI Security retention receipt conflict")}
  return nil
 }else if !errors.Is(err,os.ErrNotExist){return err}
 // Single processing owner; the pending transaction and frozen stage
 // remain durable until this exact receipt has been written and read back.
 if err:=p.writeProcessing(path,r,captureProcessingLimit);err!=nil{return err}
 if err:=readCaptureProcessing(path,&prior);err!=nil{return err}
 if !reflect.DeepEqual(prior,r){return errors.New("FI Security retention receipt readback differs")}
 return nil
}

// ReadRetentionReceipt exposes exact checkpoint membership to the future
// authenticated capacity/custody coordinator. The caller owns the Security
// processing lane. A receipt cannot itself establish sender custody, approve
// selection policy, or move a raw retention floor.
func (p *CaptureProcessor) ReadRetentionReceipt(sequence uint64)(SecurityRetentionReceipt,error){
 var r SecurityRetentionReceipt
 if p==nil||!p.verified||sequence==0||sequence>p.current.Cursor.Sequence{
  return r,errors.New("FI Security retention receipt outside committed checkpoint")
 }
 if err:=readCaptureProcessing(p.retentionPath(sequence),&r);err!=nil{return r,err}
 if err:=validateSecurityRetentionReceipt(r,p.store.InitialCursor().SHA256);err!=nil{return r,err}
 if r.After.Sequence!=sequence{return r,errors.New("FI Security retention receipt filename differs")}
 if sequence==p.current.Cursor.Sequence&&r.After!=p.current.Cursor{
  return r,errors.New("FI Security retention receipt differs from committed cursor")
 }
 return r,nil
}


// NextWorkingCleanupReceipt reads the existing committed selection
// receipt from the installed Security state. No new evidence policy:
// selected XML is already in WindowsSecurityEvent and ignored counts
// are retained. The authority must separately verify sender custody.
func NextWorkingCleanupReceipt(path string,initial,before securitycapture.Cursor)(SecurityRetentionReceipt,bool,error){
 var zero SecurityRetentionReceipt
 var cp captureProcessingCheckpoint
 if err:=readCaptureProcessing(path,&cp);errors.Is(err,os.ErrNotExist)&&before==initial{return zero,false,nil}else if err!=nil{return zero,false,err}
 if cp.Version!=captureProcessingVersion||cp.AnchorSHA256!=initial.SHA256||cp.Cursor.Sequence<before.Sequence{return zero,false,securitycapture.ErrCorrupt}
 if cp.Cursor==before{return zero,false,nil}
 // A later incomplete transaction requires its own raw interval, not
 // all earlier completed groups. Preserve the exact Before boundary
 // that recover() uses to verify the pending source chain.
 ceiling:=cp.Cursor
 var pending captureProcessingTransaction
 if err:=readCaptureProcessing(path+".pending",&pending);err==nil{
  b,a:=pending.Before,pending.After
  if pending.Version!=captureProcessingVersion||b.Version!=captureProcessingVersion||a.Version!=captureProcessingVersion||
   b.AnchorSHA256!=initial.SHA256||a.AnchorSHA256!=initial.SHA256||
   a.Cursor.Sequence<=b.Cursor.Sequence||a.Cursor.RecordID<=b.Cursor.RecordID||
   a.Cursor.Bytes<=b.Cursor.Bytes||a.Cursor.Records<=b.Cursor.Records||
   !validSecurityRetentionHash(b.Cursor.SHA256)||!validSecurityRetentionHash(a.Cursor.SHA256)||
   (cp!=b&&cp!=a)||b.Cursor.Sequence<before.Sequence||
   (b.Cursor.Sequence==before.Sequence&&b.Cursor!=before){return zero,false,securitycapture.ErrCorrupt}
  ceiling=b.Cursor
 }else if !errors.Is(err,os.ErrNotExist){return zero,false,err}
 if ceiling==before{return zero,false,nil}
 entries,err:=os.ReadDir(filepath.Dir(path))
 if err!=nil{return zero,false,err}
 prefix:=filepath.Base(path)+".retention-"
 for _,e:=range entries{
  if !strings.HasPrefix(e.Name(),prefix){continue}
  suffix:=strings.TrimSuffix(strings.TrimPrefix(e.Name(),prefix),".json")
  n,err:=strconv.ParseUint(suffix,10,64)
  if err!=nil||fmt.Sprintf("%020d.json",n)!=strings.TrimPrefix(e.Name(),prefix){return zero,false,securitycapture.ErrCorrupt}
  if n<=before.Sequence{continue}
  if n>cp.Cursor.Sequence{return zero,false,securitycapture.ErrCorrupt}
  if n>ceiling.Sequence{return zero,false,nil}
  var r SecurityRetentionReceipt
  if err:=readCaptureProcessing(filepath.Join(filepath.Dir(path),e.Name()),&r);err!=nil{return zero,false,err}
  if err:=validateSecurityRetentionReceipt(r,initial.SHA256);err!=nil{return zero,false,err}
  if r.Before!=before||r.After.Sequence!=n||n==ceiling.Sequence&&r.After!=ceiling{return zero,false,securitycapture.ErrCorrupt}
  return r,true,nil
 }
 return zero,false,nil
}

// VerifyWorkingCleanupSource matches the raw capture interval to the
// already verified selection receipt, then binds the exact existing
// sender custody digest. No ignored XML is newly exported.
func VerifyWorkingCleanupSource(ctx context.Context,r SecurityRetentionReceipt,before,after securitycapture.Cursor,segs []securitycapture.Segment,verify func(context.Context,[]spool.ReleasedBatch)(string,bool,error))(string,bool,error){
 if ctx==nil||verify==nil||r.Before!=before||r.After!=after||len(segs)!=len(r.Segments){return "",false,securitycapture.ErrCorrupt}
 if err:=validateSecurityRetentionReceipt(r,r.AnchorSHA256);err!=nil{return "",false,err}
 for i,s:=range segs{
  v:=r.Segments[i]
  if s.Sequence!=v.Sequence||s.SHA256!=v.RawSHA256||len(s.Batch.Events)!=v.SourceMatchingEvents{return "",false,securitycapture.ErrCorrupt}
 }
 proof,ok,err:=verify(ctx,r.Members)
 if err!=nil||!ok{return "",false,err}
 if !validSecurityRetentionHash(proof){return "",false,securitycapture.ErrCorrupt}
 h:=sha256.Sum256([]byte("FI-Security-selected-custody/1:"+r.SHA256+":"+proof))
 return hex.EncodeToString(h[:]),true,nil
}
