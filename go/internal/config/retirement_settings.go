// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package config

import (
 "errors"
 "fmt"
 "strconv"
 "strings"
 "time"
)

// RetirementSettings controls the USN retirement scheduling turn.
// A committed group remains indivisible; byte/time limits are checked
// between transactions, never used to interrupt committed deletion.
type RetirementSettings struct{
 IdlePollInterval time.Duration
 MaxGroupsPerTurn int
 MaxBytesPerTurn uint64
 MaxTimePerTurn time.Duration
}

func (r *RetirementSettings) Resolve()error{
 if r.IdlePollInterval==0{r.IdlePollInterval=5*time.Second}
 if r.MaxGroupsPerTurn==0{r.MaxGroupsPerTurn=16}
 if r.MaxBytesPerTurn==0{r.MaxBytesPerTurn=512<<20}
 if r.MaxTimePerTurn==0{r.MaxTimePerTurn=10*time.Second}
 if r.IdlePollInterval<=0||r.MaxGroupsPerTurn<1||r.MaxGroupsPerTurn>4096||r.MaxBytesPerTurn==0||r.MaxTimePerTurn<=0{
  return errors.New("invalid FI USN retirement schedule")
 }
 return nil
}

func assignRetirementSetting(r *RetirementSettings,key,raw string)(bool,error){
 if !strings.HasPrefix(key,"storage_authority.retirement."){return false,nil}
 switch key{
 case "storage_authority.retirement.idle_poll_interval","storage_authority.retirement.max_time_per_turn":
  d,err:=parsePositiveDuration(key,raw);if err!=nil{return true,err}
  if key=="storage_authority.retirement.idle_poll_interval"{r.IdlePollInterval=d}else{r.MaxTimePerTurn=d}
 case "storage_authority.retirement.max_groups_per_turn":
  n,err:=strconv.ParseUint(raw,10,32)
  if err!=nil||n==0||n>4096{return true,fmt.Errorf("%s must be an integer from 1 to 4096",key)}
  r.MaxGroupsPerTurn=int(n)
 case "storage_authority.retirement.max_bytes_per_turn":
  n,err:=parsePositiveUint64(key,raw);if err!=nil{return true,err};r.MaxBytesPerTurn=n
 default:return true,fmt.Errorf("unknown FI retirement setting %q",key)
 }
 return true,nil
}
