// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package servicediag

import(
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "encoding/xml"
 "errors"
 "fmt"
 "syscall"
 "time"
 "unsafe"

 "github.com/Iron-Signal-Systems/fi/go/internal/telemetrybackend"
)

// ChannelAnchor identifies an exact retained Application record, including
// its rendered native content. Record IDs alone may be reused after clear.
type ChannelAnchor struct{
 RecordID uint64
 SHA256 string
}
type OperationalChannelCheckpoint struct{
 Cursor telemetrybackend.WindowsTelemetryCursor
 Anchor ChannelAnchor
}
func(a ChannelAnchor)valid()bool{
 b,err:=hex.DecodeString(a.SHA256)
 return a.RecordID!=0&&err==nil&&len(b)==sha256.Size&&hex.EncodeToString(b)==a.SHA256
}
func decodeChannelAnchor(raw string)(ChannelAnchor,error){
 var e struct{
  System struct{
   Channel string `xml:"Channel"`
   RecordID uint64 `xml:"EventRecordID"`
  } `xml:"System"`
 }
 if err:=xml.Unmarshal([]byte(raw),&e);err!=nil{return ChannelAnchor{},err}
 if e.System.Channel!="Application"||e.System.RecordID==0{return ChannelAnchor{},errors.New("FI telemetry: invalid Application channel witness")}
 h:=sha256.Sum256([]byte(raw))
 return ChannelAnchor{e.System.RecordID,hex.EncodeToString(h[:])},nil
}

// Read one native record only. No unbounded query or event-channel write.
func readChannelAnchor(ctx context.Context,expression string,flags uintptr)(ChannelAnchor,bool,error){
 if ctx==nil{return ChannelAnchor{},false,errors.New("FI telemetry: missing context")}
 if err:=ctx.Err();err!=nil{return ChannelAnchor{},false,err}
 channel,_:=syscall.UTF16PtrFromString("Application")
 expr,err:=syscall.UTF16PtrFromString(expression)
 if err!=nil{return ChannelAnchor{},false,err}
 h,_,e:=query.Call(0,uintptr(unsafe.Pointer(channel)),uintptr(unsafe.Pointer(expr)),flags)
 if h==0{return ChannelAnchor{},false,fmt.Errorf("FI telemetry channel query: %v",e)}
 defer closeEvent.Call(h)
 var event uintptr
 var count uint32
 ok,_,e:=next.Call(h,1,uintptr(unsafe.Pointer(&event)),0,0,uintptr(unsafe.Pointer(&count)))
 if ok==0{
  if errors.Is(e,syscall.Errno(259)){return ChannelAnchor{},false,nil}
  return ChannelAnchor{},false,fmt.Errorf("FI telemetry channel next: %v",e)
 }
 if count!=1||event==0{return ChannelAnchor{},false,errors.New("FI telemetry: invalid channel event handle")}
 defer closeEvent.Call(event)
 raw,err:=readXML(event)
 if err!=nil{return ChannelAnchor{},false,err}
 a,err:=decodeChannelAnchor(raw)
 return a,err==nil,err
}
func exactChannelAnchor(ctx context.Context,id uint64)(ChannelAnchor,bool,error){
 if id==0{return ChannelAnchor{},false,errors.New("FI telemetry: zero channel record")}
 a,ok,err:=readChannelAnchor(ctx,fmt.Sprintf("*[System[EventRecordID = %d]]",id),0x101)
 if err==nil&&ok&&a.RecordID!=id{return ChannelAnchor{},false,errors.New("FI telemetry: exact channel query differs")}
 return a,ok,err
}

func selectOperationalEpoch(prior OperationalChannelCheckpoint,oldest,through,retained ChannelAnchor)(string,uint64,error){
 if !oldest.valid()||!through.valid()||oldest.RecordID>through.RecordID{return "",0,errors.New("FI telemetry: invalid channel bounds")}
 if prior.Cursor.Epoch==""{
  if prior.Cursor.After!=0||prior.Anchor!=(ChannelAnchor{}){return "",0,errors.New("FI telemetry: incomplete initial checkpoint")}
 }else{
  if !prior.Anchor.valid()||prior.Anchor.RecordID!=prior.Cursor.After{return "",0,errors.New("FI telemetry: checkpoint anchor differs")}
  if prior.Cursor.After>=oldest.RecordID&&prior.Cursor.After<=through.RecordID&&retained==prior.Anchor{
   return prior.Cursor.Epoch,prior.Cursor.After,nil
  }
 }
 // If the exact previous anchor no longer exists, retention and log
 // replacement cannot be distinguished reliably. Start a new coverage
 // epoch conservatively; the preparation emits an explicit boundary.
 raw,err:=json.Marshal(struct{Previous OperationalChannelCheckpoint;Oldest ChannelAnchor}{prior,oldest})
 if err!=nil{return "",0,err}
 h:=sha256.Sum256(raw)
 return hex.EncodeToString(h[:]),oldest.RecordID-1,nil
}

// ReadOperationalWindow returns a bounded, coherent candidate and the
// next exact channel witness. The caller MUST persist the candidate and
// publish its exact membership before adopting next. Neither a query
// result nor a successful witness read is itself a durable checkpoint.
func ReadOperationalWindow(ctx context.Context,service string,prior OperationalChannelCheckpoint,limit int)(telemetrybackend.WindowsTelemetryWindow,OperationalChannelCheckpoint,error){
 var zero telemetrybackend.WindowsTelemetryWindow
 var noNext OperationalChannelCheckpoint
 if ctx==nil||!Supported(service)||limit<1||limit>telemetrybackend.WindowsTelemetryWindowLimit{return zero,noNext,errors.New("FI telemetry: invalid channel window request")}
 oldest,ok,err:=readChannelAnchor(ctx,"*",0x101)
 if err!=nil||!ok{return zero,noNext,errors.Join(err,errors.New("FI telemetry: oldest channel witness unavailable"))}
 through,ok,err:=readChannelAnchor(ctx,"*",0x201)
 if err!=nil||!ok{return zero,noNext,errors.Join(err,errors.New("FI telemetry: high-water witness unavailable"))}
 var retained ChannelAnchor
 if prior.Cursor.After>=oldest.RecordID&&prior.Cursor.After<=through.RecordID{
  retained,_,err=exactChannelAnchor(ctx,prior.Cursor.After)
  if err!=nil{return zero,noNext,err}
 }
 epoch,after,err:=selectOperationalEpoch(prior,oldest,through,retained)
 if err!=nil{return zero,noNext,err}
 observed:=time.Now().UTC()
 events,complete,err:=ReadOperationalEventsThrough(service,after,through.RecordID,limit)
 if err!=nil{return zero,noNext,err}
 w:=telemetrybackend.WindowsTelemetryWindow{Epoch:epoch,Oldest:oldest.RecordID,Through:through.RecordID,Complete:complete,ObservedAt:observed}
 for _,e:=range events{
  w.Events=append(w.Events,telemetrybackend.WindowsTelemetryEvent{Service:e.Service,RecordID:e.RecordID,ObservedAt:e.ObservedAt,Data:e.Data})
 }
 if complete{after=through.RecordID}else if len(events)>0{after=events[len(events)-1].RecordID}else{return zero,noNext,errors.New("FI telemetry: incomplete query without progress")}
 next,ok,err:=exactChannelAnchor(ctx,after)
 if err!=nil||!ok{return zero,noNext,errors.Join(err,errors.New("FI telemetry: successor witness unavailable"))}
 // Recheck the original retained bounds after the query. A rotation or
 // replacement during reading is retryable uncertainty, not evidence
 // that the interval was covered. The next read will derive a boundary
 // from the last durable checkpoint.
 for _,want:=range []ChannelAnchor{oldest,through,next}{
  got,ok,err:=exactChannelAnchor(ctx,want.RecordID)
  if err!=nil||!ok||got!=want{return zero,noNext,errors.Join(err,errors.New("FI telemetry: channel changed during query"))}
 }
 if epoch==prior.Cursor.Epoch&&retained.valid(){
  got,ok,err:=exactChannelAnchor(ctx,retained.RecordID)
  if err!=nil||!ok||got!=retained{return zero,noNext,errors.Join(err,errors.New("FI telemetry: prior channel witness changed during query"))}
 }
 return w,OperationalChannelCheckpoint{telemetrybackend.WindowsTelemetryCursor{Epoch:epoch,After:after},next},nil
}
