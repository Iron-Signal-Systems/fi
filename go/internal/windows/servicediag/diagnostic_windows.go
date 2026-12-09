// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

// Package servicediag retains bounded service failure messages in the
// OS-managed Application channel, outside FI's evidence/capacity ledger.
// These diagnostics are never source or admission authority.
package servicediag

import(
 "encoding/xml"
 "encoding/json"
 "errors"
 "fmt"
 "strings"
 "syscall"
 "time"
 "unicode/utf8"
 "unsafe"
 "golang.org/x/sys/windows/svc/eventlog"
)

const failureID=7101
const prefix="FI bounded service failure: "
const maxMessage=4096
func Supported(name string)bool{
 switch name{
 case "FICollector","FIGovernedRootCollector","FIGovernedObservationEngine","FIUSNEngine","FISecurityEngine","FIStorageAuthority","FISender":return true
 default:return false
 }
}
func message(reason string)string{
 reason=strings.NewReplacer("\x00"," ","\r"," ","\n"," ").Replace(strings.ToValidUTF8(reason,"?"))
 if len(reason)>maxMessage{
  reason=reason[:maxMessage]
  for !utf8.ValidString(reason){reason=reason[:len(reason)-1]}
 }
 return prefix+reason
}
// Classic event sources without registered message resources retain
// insertion strings in Application. Read XML data, not formatted text.
func ReportFailure(service,reason string)error{
 if !Supported(service)||strings.TrimSpace(reason)==""{return errors.New("invalid FI service failure")}
 log,err:=eventlog.Open(service)
 if err!=nil{return err}
 return errors.Join(log.Error(failureID,message(reason)),log.Close())
}

// 7102 is operational degradation, not a service-startup failure (7101).
// SCM stdout/stderr are not durable logs. Never make this advisory record
// a prerequisite to evidence publication or cursor advancement.
func ReportRuntimeFailure(service,reason string)error{
 if !Supported(service)||strings.TrimSpace(reason)==""{return errors.New("invalid FI runtime failure")}
 log,err:=eventlog.Open(service)
 if err!=nil{return err}
 return errors.Join(log.Warning(7102,message(reason)),log.Close())
}
// 7103 records an advisory targeted recovery phase. Diagnostics never
// grant recovery authority and logging failure never changes the result.
func ReportRecovery(service,reason string)error{
 if !Supported(service)||strings.TrimSpace(reason)==""{return errors.New("invalid FI recovery diagnostic")}
 log,err:=eventlog.Open(service)
 if err!=nil{return err}
 bounded:=strings.TrimPrefix(message(reason),prefix)
 return errors.Join(log.Info(7103,bounded),log.Close())
}
// ReportOperationalSample emits bounded locally retrievable advisory
// counters, not accepted FI source evidence. SCM and disk I/O must never
// depend on successful event-log delivery.
func ReportOperationalSample(service string,sample any)error{
 if !Supported(service){return errors.New("invalid FI operational sample source")}
 raw,err:=json.Marshal(sample)
 if err!=nil||len(raw)>maxMessage{return errors.Join(err,errors.New("FI operational sample exceeds diagnostic bound"))}
 log,err:=eventlog.Open(service)
 if err!=nil{return err}
 return errors.Join(log.Info(7104,string(raw)),log.Close())
}
var api=syscall.NewLazyDLL("wevtapi.dll")
var query=api.NewProc("EvtQuery")
var next=api.NewProc("EvtNext")
var render=api.NewProc("EvtRender")
var closeEvent=api.NewProc("EvtClose")
type failureEvent struct{
 System struct{
  Provider struct{Name string `xml:"Name,attr"`} `xml:"Provider"`
  ID uint32 `xml:"EventID"`
  RecordID uint64 `xml:"EventRecordID"`
  Created struct{Time string `xml:"SystemTime,attr"`} `xml:"TimeCreated"`
 } `xml:"System"`
 Data []string `xml:"EventData>Data"`
}
func decodeFailure(raw,service string,since,now time.Time)(string,bool){
 var event failureEvent
 if xml.Unmarshal([]byte(raw),&event)!=nil||event.System.Provider.Name!=service||event.System.ID!=failureID{return "",false}
 at,err:=time.Parse(time.RFC3339Nano,event.System.Created.Time)
 if err!=nil||at.Before(since)||at.After(now.Add(time.Minute)){return "",false}
 for _,data:=range event.Data{
  if strings.HasPrefix(data,prefix)&&len(data)<=len(prefix)+maxMessage&&len(data)>len(prefix){return strings.TrimPrefix(data,prefix),true}
 }
 return "",false
}
func readXML(h uintptr)(string,error){
 var used,props uint32
 ok,_,e:=render.Call(0,h,1,0,0,uintptr(unsafe.Pointer(&used)),uintptr(unsafe.Pointer(&props)))
 if ok!=0||!errors.Is(e,syscall.Errno(122))||used<2||used>1<<20{return "",fmt.Errorf("FI diagnostic render size: %v",e)}
 buffer:=make([]uint16,(used+1)/2)
 ok,_,e=render.Call(0,h,1,uintptr(len(buffer)*2),uintptr(unsafe.Pointer(&buffer[0])),uintptr(unsafe.Pointer(&used)),uintptr(unsafe.Pointer(&props)))
 if ok==0||used>uint32(len(buffer)*2){return "",fmt.Errorf("FI diagnostic render: %v",e)}
 return syscall.UTF16ToString(buffer),nil
}
// Bounded, read-only lookup of an exact service and launch interval.
func LatestFailure(service string,startedAt time.Time)(string,error){
 if !Supported(service)||startedAt.IsZero(){return "",errors.New("invalid FI service diagnostic query")}
 channel,_:=syscall.UTF16PtrFromString("Application")
 expression,_:=syscall.UTF16PtrFromString(fmt.Sprintf("*[System[Provider[@Name='%s'] and EventID=%d]]",service,failureID))
 h,_,e:=query.Call(0,uintptr(unsafe.Pointer(channel)),uintptr(unsafe.Pointer(expression)),0x201)
 if h==0{return "",fmt.Errorf("FI diagnostic EvtQuery: %v",e)}
 defer closeEvent.Call(h)
 now:=time.Now().UTC()
 for i:=0;i<16;i++{
  var event uintptr
  var count uint32
  ok,_,e:=next.Call(h,1,uintptr(unsafe.Pointer(&event)),0,0,uintptr(unsafe.Pointer(&count)))
  if ok==0{
   if errors.Is(e,syscall.Errno(259)){break}
   return "",fmt.Errorf("FI diagnostic EvtNext: %v",e)
  }
  if count!=1||event==0{return "",errors.New("invalid FI diagnostic event handle")}
  raw,err:=readXML(event)
  closeEvent.Call(event)
  if err!=nil{return "",err}
  if detail,ok:=decodeFailure(raw,service,startedAt.Add(-time.Second),now);ok{return detail,nil}
 }
 return "",fmt.Errorf("no matching %s Application failure event since %s",service,startedAt.UTC().Format(time.RFC3339Nano))
}


// OperationalEvent is a bounded read-only projection of the native event
// channel. RecordID is the OS event identity, not a transport ACK or a
// cursor that permits deletion. The caller must durably publish before
// recording a delivery checkpoint.
type OperationalEvent struct{
 Service string
 RecordID uint64
 ObservedAt time.Time
 Data json.RawMessage
}
func decodeOperationalEvent(raw,service string,after uint64,now time.Time)(OperationalEvent,error){
 var e failureEvent
 var zero OperationalEvent
 if err:=xml.Unmarshal([]byte(raw),&e);err!=nil{return zero,err}
 if !Supported(service)||e.System.Provider.Name!=service||e.System.ID!=7104||e.System.RecordID<=after{return zero,errors.New("FI operational event identity differs")}
 at,err:=time.Parse(time.RFC3339Nano,e.System.Created.Time)
 if err!=nil||at.After(now.Add(time.Minute)){return zero,errors.New("FI operational event timestamp invalid")}
 if len(e.Data)!=1||len(e.Data[0])>maxMessage||len(e.Data[0])==0||!json.Valid([]byte(e.Data[0]))||!strings.HasPrefix(strings.TrimSpace(e.Data[0]),"{"){return zero,errors.New("FI operational event data invalid")}
 return OperationalEvent{service,e.System.RecordID,at.UTC(),json.RawMessage(e.Data[0])},nil
}

// ReadOperationalEvents reads the oldest matching retained events first,
// after an explicit OS record ID. No write, event clear or acknowledgement
// is performed. A channel reset/overwrite must be handled by the caller
// with a separate coverage check; an empty result is not continuity proof.
func ReadOperationalEvents(service string,after uint64,limit int)([]OperationalEvent,error){
 events,_,err:=ReadOperationalEventsThrough(service,after,^uint64(0),limit)
 return events,err
}

// ReadOperationalEventsThrough fixes the high water before query admission.
// Exhaustion is a query fact, not proof the channel did not rotate or reset.
func ReadOperationalEventsThrough(service string,after,through uint64,limit int)([]OperationalEvent,bool,error){
 if !Supported(service)||limit<1||limit>256||after>through{return nil,false,errors.New("invalid FI operational event query")}
 channel,_:=syscall.UTF16PtrFromString("Application")
 expressionText:=fmt.Sprintf("*[System[Provider[@Name='%s'] and EventID=7104 and EventRecordID > %d and EventRecordID <= %d]]",service,after,through)
 // Preserve the original unbounded readback query. XPath's numeric
 // range need not represent the unsigned sentinel exactly.
 if through==^uint64(0){expressionText=fmt.Sprintf("*[System[Provider[@Name='%s'] and EventID=7104 and EventRecordID > %d]]",service,after)}
 expression,_:=syscall.UTF16PtrFromString(expressionText)
 h,_,e:=query.Call(0,uintptr(unsafe.Pointer(channel)),uintptr(unsafe.Pointer(expression)),0x101)
 if h==0{return nil,false,fmt.Errorf("FI operational EvtQuery: %v",e)}
 defer closeEvent.Call(h)
 now:=time.Now().UTC()
 out:=make([]OperationalEvent,0,limit)
 for len(out)<limit{
  var event uintptr
  var count uint32
  ok,_,e:=next.Call(h,1,uintptr(unsafe.Pointer(&event)),0,0,uintptr(unsafe.Pointer(&count)))
  if ok==0{
   if errors.Is(e,syscall.Errno(259)){return out,true,nil}
   return nil,false,fmt.Errorf("FI operational EvtNext: %v",e)
  }
  if count!=1||event==0{return nil,false,errors.New("invalid FI operational event handle")}
  raw,err:=readXML(event)
  closeEvent.Call(event)
  if err!=nil{return nil,false,err}
  item,err:=decodeOperationalEvent(raw,service,after,now)
  if err!=nil{return nil,false,err}
  if item.RecordID>through{return nil,false,errors.New("FI operational event exceeded query high water")}
  out=append(out,item)
  after=item.RecordID
 }
 return out,after==through,nil
}
