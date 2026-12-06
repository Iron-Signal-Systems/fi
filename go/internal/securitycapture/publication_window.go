// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package securitycapture

import (
 "errors"
 "time"
)

// PublicationWindow tracks the age of outstanding durable capture without
// opening any segment or holding a cleanup lock. The source log is already
// the durable queue. A restart can process the outstanding queue immediately.
// These count/byte inputs are conservative SOURCE bounds: the selected
// transport payload can be smaller. There is no claim of a transport release.
type PublicationWindow struct{ first time.Time }

func(w *PublicationWindow) Due(now time.Time,processed,captured Cursor,maxRecords,maxBytes uint64,maxAge time.Duration)(bool,error){
 if w==nil||now.IsZero()||maxRecords==0||maxBytes==0||maxAge<=0{
  return false,errors.New("invalid Security publication window")
 }
 if captured.Sequence<processed.Sequence||captured.Records<processed.Records||captured.Bytes<processed.Bytes{
  return false,ErrCorrupt
 }
 if captured.Sequence==processed.Sequence{
  if captured!=processed{return false,ErrCorrupt}
  w.first=time.Time{}
  return false,nil
 }
 if captured.Records==processed.Records||captured.Bytes==processed.Bytes{return false,ErrCorrupt}
 if w.first.IsZero(){w.first=now}
 return captured.Records-processed.Records>=maxRecords||
  captured.Bytes-processed.Bytes>=maxBytes||
  now.Sub(w.first)>=maxAge,nil
}
