// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package config

import ("testing";"time")

func TestRetirementSettings(t *testing.T){
 var r RetirementSettings
 for k,v:=range map[string]string{
  "storage_authority.retirement.idle_poll_interval":"3s",
  "storage_authority.retirement.max_groups_per_turn":"8",
  "storage_authority.retirement.max_bytes_per_turn":"256m",
  "storage_authority.retirement.max_time_per_turn":"4s",
 }{ok,err:=assignRetirementSetting(&r,k,v);if !ok||err!=nil{t.Fatal(k,err)}}
 if err:=r.Resolve();err!=nil||r!=(RetirementSettings{3*time.Second,8,256<<20,4*time.Second}){t.Fatal(r,err)}
 for _,k:=range []string{"idle_poll_interval","max_groups_per_turn","max_bytes_per_turn","max_time_per_turn"}{
  if ok,err:=assignRetirementSetting(&r,"storage_authority.retirement."+k,"0");!ok||err==nil{t.Fatal(k)}
 }
}
func TestOperationalDurationHumanUnits(t *testing.T){
 for raw,want:=range map[string]time.Duration{"5m":5*time.Minute,"250ms":250*time.Millisecond,"4d":96*time.Hour,"2w":336*time.Hour,"1h30m":90*time.Minute}{
  got,err:=ParseOperationalDuration(raw);if err!=nil||got!=want{t.Fatal(raw,got,err)}
 }
 for _,raw:=range []string{"999999999999999999w","1.5d","-1w","4 d"}{if _,err:=ParseOperationalDuration(raw);err==nil{t.Fatal(raw)}}
}
