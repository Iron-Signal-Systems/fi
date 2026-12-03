// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package securityevent

import(
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "reflect"

 "github.com/Iron-Signal-Systems/fi/go/internal/securitycapture"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

const SecurityRawRecordKind="WindowsSecurityRawEvidence"

// One original segment per raw replay group limits peak memory and avoids
// staging a second copy of the XML. The frozen derived group supplies the
// immutable timestamp and replay limits. Raw and projected records have
// distinct deterministic batch identities, but are released together only
// after the same original-source checkpoint commits.
func rawSegmentReplay(store *securitycapture.Store,before securitycapture.Cursor,seg securitycapture.Segment,v capturedGroupStage)(spool.ReplayGroup,securitycapture.Cursor,error){
 chunks,next,err:=store.RawEvidence(before,seg)
 if err!=nil{return spool.ReplayGroup{},before,err}
 key:=sha256.Sum256([]byte(securitycapture.RawEvidenceVersion+":"+store.InitialCursor().SHA256+":"+seg.SHA256))
 g:=spool.ReplayGroup{Key:hex.EncodeToString(key[:]),WrittenAt:v.WrittenAt,Collector:v.Collector,Limits:v.Limits}
 for _,chunk:=range chunks{
  raw,err:=json.Marshal(chunk)
  if err!=nil{return spool.ReplayGroup{},before,err}
  g.Records=append(g.Records,spool.ReplayRecord{Kind:SecurityRawRecordKind,ScopeID:v.ScopeID,Payload:raw})
 }
 return g,next,nil
}

// Regenerate exact raw member hashes from original source at preparation
// and recovery. No durable raw publication is trusted merely by count.
// If publish is nil this performs no filesystem mutations.
func(p *CaptureProcessor)rawGroupMembership(ctx context.Context,v capturedGroupStage,publish func(context.Context,spool.ReplayGroup)([]spool.ReleasedBatch,error))([]spool.ReleasedBatch,error){
 if ctx==nil||p==nil||p.store==nil||len(v.Segments)==0||len(v.Segments)>maxCapturedGroupSegments{return nil,securitycapture.ErrCorrupt}
 cursor:=v.Before
 var out []spool.ReleasedBatch
 for _,prepared:=range v.Segments{
  if err:=ctx.Err();err!=nil{return nil,err}
  seg,next,ok,err:=p.store.ReadNext(cursor)
  if err!=nil{return nil,err}
  if !ok||seg.Sequence!=prepared.Sequence||seg.SHA256!=prepared.RawSHA256||len(seg.Batch.Events)!=prepared.SourceMatchingEvents||seg.Batch.BookmarkXML!=prepared.BookmarkXML{return nil,securitycapture.ErrCorrupt}
  g,after,err:=rawSegmentReplay(p.store,cursor,seg,v)
  if err!=nil{return nil,err}
  if after!=next{return nil,securitycapture.ErrCorrupt}
  expected,err:=spool.ReplayGroupMembership(g)
  if err!=nil{return nil,err}
  if len(expected)>spool.MaxCheckpointReleaseMembers-len(out){return nil,errors.New("Security raw release exceeds bounded membership")}
  if publish!=nil{
   got,err:=publish(ctx,g)
   if err!=nil{return nil,err}
   if !reflect.DeepEqual(got,expected){return nil,errors.New("Security raw publication differs from exact original membership")}
  }
  out=append(out,expected...)
  cursor=next
 }
 if cursor!=v.After{return nil,securitycapture.ErrCorrupt}
 return out,nil
}
