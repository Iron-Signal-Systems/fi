// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package servicediag

import(
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/telemetrybackend"
)
func TestChannelWitnessRequiresExactRetainedRecord(t *testing.T){
 raw:=`<Event><System><Channel>Application</Channel><EventRecordID>10</EventRecordID></System><EventData><Data>original</Data></EventData></Event>`
 oldest,err:=decodeChannelAnchor(raw);if err!=nil{t.Fatal(err)}
 changed,err:=decodeChannelAnchor(strings.Replace(raw,"original","changed",1));if err!=nil||changed==oldest{t.Fatal("reused record ID not distinguished",err)}
 through,err:=decodeChannelAnchor(strings.Replace(raw,">10<",">30<",1));if err!=nil{t.Fatal(err)}
 if _,err:=decodeChannelAnchor(strings.Replace(raw,"Application","System",1));err==nil{t.Fatal("wrong channel admitted")}
 prior:=OperationalChannelCheckpoint{telemetrybackend.WindowsTelemetryCursor{Epoch:"old-epoch",After:10},oldest}
 epoch,after,err:=selectOperationalEpoch(prior,oldest,through,oldest)
 if err!=nil||epoch!="old-epoch"||after!=10{t.Fatal("exact retained continuity lost",epoch,after,err)}
 epoch,after,err=selectOperationalEpoch(prior,oldest,through,changed)
 if err!=nil||epoch=="old-epoch"||after!=9{t.Fatal("reused record did not reset coverage",epoch,after,err)}
 again,_,err:=selectOperationalEpoch(prior,oldest,through,changed)
 if err!=nil||again!=epoch{t.Fatal("retry epoch changed",err)}
 later:=through
 epoch,after,err=selectOperationalEpoch(prior,later,later,ChannelAnchor{})
 if err!=nil||epoch=="old-epoch"||after!=29{t.Fatal("retention loss not explicit",epoch,after,err)}
 prior.Anchor=ChannelAnchor{}
 if _,_,err:=selectOperationalEpoch(prior,oldest,through,oldest);err==nil{t.Fatal("unwitnessed cursor admitted")}
}
