// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package telemetrybackend

import(
 "bytes"
 "crypto/sha256"
 "encoding/binary"
 "encoding/json"
 "errors"
 "io"
)

// Each service has one fixed-size checkpoint slot, not a new quota.
// 256 maximum-size native samples plus their envelope fit this bound.
// Replacement reserves the same size and settles zero retained growth.
// This avoids unbounded false ledger charges when pending is cleared.
const WindowsPublisherSlotBytes=2<<20
const publisherSlotHeader=8+sha256.Size
func encodePublisherSlot(s WindowsPublisherState)([]byte,error){
 if err:=validatePublisherState(s,s.Host,s.Service);err!=nil{return nil,err}
 var b bytes.Buffer
 enc:=json.NewEncoder(&b)
 enc.SetEscapeHTML(false)
 if err:=enc.Encode(s);err!=nil{return nil,err}
 raw:=b.Bytes()
 if len(raw)==0||len(raw)>WindowsPublisherSlotBytes-publisherSlotHeader{return nil,errors.New("FI telemetry: publisher state exceeds fixed custody slot")}
 slot:=make([]byte,WindowsPublisherSlotBytes)
 binary.BigEndian.PutUint64(slot[:8],uint64(len(raw)))
 sum:=sha256.Sum256(raw)
 copy(slot[8:publisherSlotHeader],sum[:])
 copy(slot[publisherSlotHeader:],raw)
 return slot,nil
}
func decodePublisherSlot(slot []byte,host,service string)(WindowsPublisherState,error){
 var zero WindowsPublisherState
 if len(slot)!=WindowsPublisherSlotBytes{return zero,errors.New("FI telemetry: publisher slot size differs")}
 n:=binary.BigEndian.Uint64(slot[:8])
 if n==0||n>uint64(len(slot)-publisherSlotHeader){return zero,errors.New("FI telemetry: publisher slot length invalid")}
 end:=publisherSlotHeader+int(n)
 raw:=slot[publisherSlotHeader:end]
 sum:=sha256.Sum256(raw)
 if !bytes.Equal(slot[8:publisherSlotHeader],sum[:]){return zero,errors.New("FI telemetry: publisher slot digest differs")}
 for _,v:=range slot[end:]{if v!=0{return zero,errors.New("FI telemetry: publisher slot padding differs")}}
 d:=json.NewDecoder(bytes.NewReader(raw));d.DisallowUnknownFields()
 var s WindowsPublisherState
 if err:=d.Decode(&s);err!=nil{return zero,err}
 if err:=d.Decode(new(any));err!=io.EOF{return zero,errors.New("FI telemetry: trailing publisher state")}
 if err:=validatePublisherState(s,host,service);err!=nil{return zero,err}
 return s,nil
}
