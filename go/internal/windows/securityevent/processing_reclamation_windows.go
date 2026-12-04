// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package securityevent

import(
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "reflect"

 "github.com/Iron-Signal-Systems/fi/go/internal/securitycapture"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

type ProcessingArtifact struct{Name,SHA256 string;Bytes uint64}

// CompletedProcessingArtifacts is a read-only authority proof. The caller
// holds the exclusive native cleanup guard. Only the exact committed
// checkpoint, retention receipt, frozen group and deterministic release
// membership can authorize removal of transient processing metadata.
// Neither the current checkpoint nor retention receipts are deletable.
func CompletedProcessingArtifacts(path string,initial securitycapture.Cursor)([]ProcessingArtifact,error){
 var cp captureProcessingCheckpoint
 if err:=readCaptureProcessing(path,&cp);errors.Is(err,os.ErrNotExist){return nil,nil}else if err!=nil{return nil,err}
 if cp.Version!=captureProcessingVersion||cp.AnchorSHA256!=initial.SHA256{return nil,securitycapture.ErrCorrupt}
 var g capturedGroupStage
 var v capturedStage
 groupErr:=readCaptureProcessingBounded(path+".group",&g,capturedStageLimit)
 stageErr:=readCaptureProcessingBounded(path+".stage",&v,capturedStageLimit)
 if groupErr!=nil&&!errors.Is(groupErr,os.ErrNotExist){return nil,groupErr}
 if stageErr!=nil&&!errors.Is(stageErr,os.ErrNotExist){return nil,stageErr}
 if groupErr==nil&&stageErr==nil{return nil,securitycapture.ErrCorrupt}
 if groupErr!=nil&&stageErr!=nil{
  if _,err:=os.Lstat(path+".pending");!errors.Is(err,os.ErrNotExist){return nil,securitycapture.ErrCorrupt}
  return nil,nil
 }
 group:=groupErr==nil
 sequence:=v.Prepared.Sequence
 if group{sequence=g.After.Sequence}
 if sequence>cp.Cursor.Sequence{return nil,nil}
 if sequence!=cp.Cursor.Sequence{return nil,securitycapture.ErrCorrupt}
 var receipt SecurityRetentionReceipt
 if err:=readCaptureProcessing(fmt.Sprintf("%s.retention-%020d.json",path,sequence),&receipt);errors.Is(err,os.ErrNotExist){return nil,nil}else if err!=nil{return nil,err}
 if err:=validateSecurityRetentionReceipt(receipt,initial.SHA256);err!=nil{return nil,err}
 if receipt.After!=cp.Cursor{return nil,securitycapture.ErrCorrupt}
 var replay spool.ReplayGroup
 var err error
 var segments []PreparedSecuritySegment
 artifact:=path+".stage"
 if group{
  if g.Before!=receipt.Before||g.After!=receipt.After{return nil,securitycapture.ErrCorrupt}
  replay,_,err=g.replay()
  segments=g.Segments
  artifact=path+".group"
 }else{
  if v.Prepared.BookmarkXML!=receipt.After.BookmarkXML{return nil,securitycapture.ErrCorrupt}
  replay,err=v.replayGroup()
  segments=[]PreparedSecuritySegment{v.Prepared}
 }
 if err!=nil{return nil,err}
 if len(segments)!=len(receipt.Segments){return nil,securitycapture.ErrCorrupt}
 selected:=0
 for i,p:=range segments{
  expected:=SecurityRetentionSegment{Sequence:p.Sequence,RawSHA256:p.RawSHA256,SourceMatchingEvents:p.SourceMatchingEvents,SelectedEvents:len(p.Selected),IgnoredEvents:p.IgnoredEvents}
  if expected!=receipt.Segments[i]{return nil,securitycapture.ErrCorrupt}
  selected+=len(p.Selected)
 }
 members,err:=spool.ReplayGroupMembership(replay)
 if err!=nil||!reflect.DeepEqual(members,receipt.Members){return nil,errors.Join(err,securitycapture.ErrCorrupt)}
 var out []ProcessingArtifact
 measure:=func(p string,limit int64)error{
  i,err:=os.Lstat(p);if err!=nil{return err}
  if !i.Mode().IsRegular()||i.Size()<=0||i.Size()>limit{return securitycapture.ErrCorrupt}
  raw,err:=os.ReadFile(p);if err!=nil||int64(len(raw))!=i.Size(){return errors.Join(err,securitycapture.ErrCorrupt)}
  h:=sha256.Sum256(raw)
  out=append(out,ProcessingArtifact{filepath.Base(p),hex.EncodeToString(h[:]),uint64(len(raw))})
  return nil
 }
 var pending captureProcessingTransaction
 if err:=readCaptureProcessing(path+".pending",&pending);err==nil{
  n:=0;if group{n=len(segments)}
  if pending.Version!=captureProcessingVersion||pending.Before!=(captureProcessingCheckpoint{captureProcessingVersion,initial.SHA256,receipt.Before})||pending.After!=cp||pending.GroupSegments!=n||pending.Selected!=selected||!reflect.DeepEqual(pending.Members,receipt.Members){return nil,securitycapture.ErrCorrupt}
  if err:=measure(path+".pending",captureProcessingLimit);err!=nil{return nil,err}
 }else if !errors.Is(err,os.ErrNotExist){return nil,err}
 if err:=measure(artifact,capturedStageLimit);err!=nil{return nil,err}
 return out,nil
}
