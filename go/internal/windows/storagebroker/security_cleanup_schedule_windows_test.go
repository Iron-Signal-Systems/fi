// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import(
 "errors"
 "testing"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

func TestSecurityContinuityScheduleOnlyDefersRoutineReadback(t *testing.T){
 now:=time.Now()
 s:=securityContinuitySchedule{}
 u:=ficustody.StorageUsage{LimitBytes:1000,UsedBytes:100}
 if due,err:=s.due(now,u);err!=nil||!due{t.Fatal("initial measurement",err)}
 s.last=now
 if due,err:=s.due(now.Add(5*time.Second),u);err!=nil||due{t.Fatal("idle repeated inventory",err)}
 if due,err:=s.due(now.Add(time.Minute),u);err!=nil||!due{t.Fatal("periodic check omitted",err)}
 u.UsedBytes=749;u.ReservedBytes=1
 if due,err:=s.due(now.Add(time.Second),u);err!=nil||!due{t.Fatal("pressure did not trigger",err)}
 u.Poisoned=true
 if _,err:=s.due(now,u);!errors.Is(err,ficustody.ErrStorageAccountingPoisoned){t.Fatal("poison ignored",err)}
}
func TestSecurityCleanupPollReturnsToActiveOnWorkOrError(t *testing.T){
 var p securityCleanupPoll
 for i:=0;i<2;i++{if p.next(false,nil)!=securityCleanupActivePoll{t.Fatal("early backoff")}}
 if p.next(false,nil)!=securityCleanupIdlePoll{t.Fatal("idle backoff missing")}
 if p.next(true,nil)!=securityCleanupActivePoll||p.idle!=0{t.Fatal("work did not reset")}
 for i:=0;i<5;i++{p.next(false,nil)}
 if p.next(false,errors.New("fixture"))!=securityCleanupActivePoll||p.idle!=0{t.Fatal("error did not reset")}
}
