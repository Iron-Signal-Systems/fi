// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package securitycapture

import (
 "errors"
 "time"
)

// These are raw capture safety/latency bounds, not transport batch sizes.
// The native reader may return fewer events per read. Keep its exact last
// bookmark until the owning store commits the entire accumulated segment.
const (
 CaptureTargetBytes = 2<<20
 CaptureMaxAge = time.Second
)

type Accumulator struct{
 pending Batch
 rawBytes int
 first time.Time
 failed bool
 persist func(Batch)error
}

func NewAccumulator(persist func(Batch)error)(*Accumulator,error){
 if persist==nil{return nil,errors.New("Security capture accumulator requires durable sink")}
 return &Accumulator{persist:persist},nil
}
func(a *Accumulator) Deadline()time.Time{
 if a==nil||a.first.IsZero(){return time.Time{}}
 return a.first.Add(CaptureMaxAge)
}

// Add accepts a complete native chunk and its exact final bookmark. No
// intermediate bookmark is claimed durable. If it cannot fit, commit the
// earlier accumulated chunk first. A sink error permanently stops this
// owner; only a strict subscription from the store cursor may restart it.
func(a *Accumulator) Add(now time.Time,b Batch)error{
 if a==nil||a.failed||now.IsZero()||len(b.Events)==0||len(b.Events)>MaxEvents||
  len(b.BookmarkXML)==0||len(b.BookmarkXML)>MaxEventBytes{
  return errors.New("invalid Security capture accumulator input")
 }
 n:=0
 for _,e:=range b.Events{
  if len(e.RawXML)==0||len(e.RawXML)>MaxEventBytes||e.CapturedUTC.IsZero()||
   len(e.RawXML)>CaptureTargetBytes-n{return errors.New("Security native chunk exceeds raw capture bound")}
  n+=len(e.RawXML)
 }
 if len(a.pending.Events)>0&&
  (len(b.Events)>MaxEvents-len(a.pending.Events)||n>CaptureTargetBytes-a.rawBytes||!now.Before(a.Deadline())){
  if err:=a.Flush();err!=nil{return err}
 }
 if len(a.pending.Events)==0{a.first=now}
 a.pending.Events=append(a.pending.Events,b.Events...)
 a.pending.BookmarkXML=b.BookmarkXML
 a.rawBytes+=n
 if len(a.pending.Events)==MaxEvents||a.rawBytes==CaptureTargetBytes{return a.Flush()}
 return nil
}
func(a *Accumulator) Flush()error{
 if a==nil||a.failed{return errors.New("Security capture accumulator stopped")}
 if len(a.pending.Events)==0{return nil}
 if err:=a.persist(a.pending);err!=nil{a.failed=true;return err}
 a.pending=Batch{}
 a.rawBytes=0
 a.first=time.Time{}
 return nil
}
