// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "io"
 "os"
 "path/filepath"

 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

// Stream exact encoded bytes once, verifying the retained extent in the
// same pass as the network write. No decompression or recompression.
// An incomplete or changed frame requires closing the failed connection;
// a subsequent ACK must not be consumed or persisted by this session.
func sendRetainedNativeFrame(ctx context.Context,w io.Writer,path string,extent nativeFrameExtent)error{
 if err:=ctx.Err();err!=nil{return err}
 f,err:=openIndependentSnapshotFile(path)
 if err!=nil{return err}
 defer f.Close()
 info,err:=f.Stat()
 if err!=nil{return err}
 if info.Size()<=0||uint64(info.Size())!=extent.Bytes{return errors.New("FI retained native frame size differs")}
 h:=sha256.New()
 r:=&rollingContextReader{ctx:ctx,ReadCloser:f}
 n,err:=io.CopyN(io.MultiWriter(w,h),r,int64(extent.Bytes))
 if err!=nil{return err}
 var tail [1]byte
 extra,end:=io.ReadFull(r,tail[:])
 if extra!=0||!errors.Is(end,io.EOF)||uint64(n)!=extent.Bytes||hex.EncodeToString(h.Sum(nil))!=extent.SHA256{return errors.New("FI retained native frame extent differs")}
 return ctx.Err()
}

func sendRetainedNativeSession(ctx context.Context,stream io.ReadWriter,session *transportgeneration.RollingBatchSession,frameDir string,idx nativeFramePoolIndex,onACK func(transportgeneration.RollingBatchReply)error)error{
 if stream==nil||session==nil||onACK==nil||session.Count()!=len(idx.Frames){return errors.New("FI retained native session requires exact admitted frame set")}
 if err:=ctx.Err();err!=nil{return err}
 if err:=session.WriteInventory(stream);err!=nil{return err}
 for i,extent:=range idx.Frames{
  if err:=ctx.Err();err!=nil{return err}
  ordinal:=uint32(i)
  decision,err:=transportgeneration.ReadRollingBatchReply(stream)
  if err!=nil{return err}
  if err:=session.MatchDecision(ordinal,decision);err!=nil{return err}
  if decision.Outcome==transportgeneration.RollingReplyAlreadyRecorded{
   if err:=onACK(decision);err!=nil{return err}
   continue
  }
  if err:=sendRetainedNativeFrame(ctx,stream,filepath.Join(frameDir,nativeFrameName(i)),extent);err!=nil{return err}
  ack,err:=transportgeneration.ReadRollingBatchReply(stream)
  if err!=nil{return err}
  if err:=session.MatchACK(ordinal,ack);err!=nil{return err}
  if err:=onACK(ack);err!=nil{return err}
 }
 return nil
}

// DeliverStagedRollingNativePool sends a previously committed frame set.
// The caller must hold the exact admitted lane and pool object exclusively,
// establish authenticated receiver TLS, and set a bounded stream deadline.
// No originals or frame files are retired here. A complete local receipt
// is recovered without network or payload I/O.
func DeliverStagedRollingNativePool(ctx context.Context,lane IndependentPoolLane,pool,sourceID string,stream io.ReadWriter,maxData,maxManifest,maxEnvelope,maxWire uint64,a *IndependentWorkingAccounting)error{
 if ctx==nil||lane.ID==""{return errors.New("FI staged native delivery requires lane and context")}
 if err:=ctx.Err();err!=nil{return err}
 if err:=a.validate();err!=nil{return err}
 for _,p:=range []string{lane.Spool,lane.ClaimRoot}{if err:=verifyIndependentPoolRoots(p,pool);err!=nil{return err}}
 dir,c,err:=loadRollingActiveClaim(lane.Spool,lane.ClaimRoot,sourceID)
 if err!=nil{return err}
 inv,err:=readRollingActiveInventory(dir)
 if err!=nil{return err}
 if err:=validateRollingActiveInventory(c,inv,maxData,maxManifest,maxEnvelope);err!=nil{return err}
 return deliverRetainedNativePool(ctx,dir,pool,c,inv,stream,maxWire,a,nil)
}

func deliverRetainedNativePool(ctx context.Context,dir,pool string,c IndependentClaim,inv rollingActiveInventory,stream io.ReadWriter,maxWire uint64,a *IndependentWorkingAccounting,admitted *nativeFramePoolIndex)error{
 return persistCompleteRollingSession(ctx,dir,inv.ClaimSHA256,inv.Signed,a,func(session *transportgeneration.RollingBatchSession,onACK func(transportgeneration.RollingBatchReply)error)error{
  if stream==nil{return errors.New("FI retained native delivery requires authenticated stream")}
  frameDir:=filepath.Join(pool,nativeFramePoolPrefix+c.GenerationID)
  info,err:=os.Lstat(frameDir)
  if err!=nil{return err}
  if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return errors.New("FI retained native pool not a real directory")}
  idx,err:=readNativeFramePoolIndex(frameDir,c,inv,maxWire)
  if err!=nil{return err}
  if admitted!=nil&&!sameNativeFrameIndex(idx,*admitted){return errors.New("FI retained frame index differs from durable handoff")}
  entries,err:=os.ReadDir(frameDir)
  if err!=nil{return err}
  if len(entries)!=len(idx.Frames)+1{return errors.New("FI retained native frame count differs")}
  expected:=map[string]bool{nativeFramePoolReceipt:true}
  for i:=range idx.Frames{expected[nativeFrameName(i)]=true}
  for _,e:=range entries{
   if !expected[e.Name()]||!e.Type().IsRegular(){return errors.New("FI retained native frame namespace differs")}
  }
  return sendRetainedNativeSession(ctx,stream,session,frameDir,idx,onACK)
 })
}
