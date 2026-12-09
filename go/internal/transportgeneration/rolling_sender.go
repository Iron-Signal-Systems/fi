// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package transportgeneration

import("errors";"fmt";"io")

// RollingOpenBatch supplies the exact immutable artifacts for an entry.
// The helper closes both readers. It never deletes or changes sender state.
type RollingOpenBatch func(BatchInventoryEntry)(manifest,data io.ReadCloser,err error)

// SendRollingSession runs the sequential persistent-connection baseline.
// The caller MUST establish and verify mTLS and set bounded deadlines.
// onACK runs only after an exact matching recorded or already_recorded
// response. Production retirement must be implemented by the owning sender
// spool, not by this helper. No compressed intermediate spool.
func SendRollingSession(r io.Reader,w io.Writer,s *RollingBatchSession,maxWire uint64,open RollingOpenBatch,onACK func(RollingBatchReply)error)error{
    if r==nil||w==nil||s==nil||s.Count()==0||maxWire<4||open==nil||onACK==nil{return errors.New("rolling sender: invalid session")}
    if err:=s.WriteInventory(w);err!=nil{return err}
    for i:=0;i<s.Count();i++{
        ordinal:=uint32(i)
        decision,err:=ReadRollingBatchReply(r)
        if err!=nil{return err}
        if err=s.MatchDecision(ordinal,decision);err!=nil{return err}
        if decision.Outcome==RollingReplyAlreadyRecorded{
            if err=onACK(decision);err!=nil{return err}
            continue
        }
        entry,err:=s.Entry(ordinal)
        if err!=nil{return err}
        manifest,data,err:=open(entry)
        if err!=nil||manifest==nil||data==nil{
            if manifest!=nil{_ = manifest.Close()}
            if data!=nil{_ = data.Close()}
            return errors.Join(err,errors.New("rolling sender: original pair unavailable"))
        }
        err=errors.Join(WriteRollingBatchFrame(w,entry,manifest,data,maxWire),manifest.Close(),data.Close())
        if err!=nil{return fmt.Errorf("rolling sender batch %s: %w",entry.BatchID,err)}
        ack,err:=ReadRollingBatchReply(r)
        if err!=nil{return err}
        if err=s.MatchACK(ordinal,ack);err!=nil{return err}
        if err=onACK(ack);err!=nil{return err}
    }
    return nil
}
