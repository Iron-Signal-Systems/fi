// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package config

import (
 "errors"
 "strconv"
 "time"
)

// ParseOperationalDuration accepts standard Go durations and whole days
// or weeks. A day is exactly 24 hours, not a calendar interval.
func ParseOperationalDuration(raw string)(time.Duration,error){
 if len(raw)>1&&(raw[len(raw)-1]=='d'||raw[len(raw)-1]=='w'){
  n,err:=strconv.ParseUint(raw[:len(raw)-1],10,64)
  unit:=uint64(24*time.Hour)
  if raw[len(raw)-1]=='w'{unit*=7}
  if err!=nil||n>uint64(1<<63-1)/unit{return 0,errors.New("invalid or overflowing FI day/week duration")}
  return time.Duration(n*unit),nil
 }
 return time.ParseDuration(raw)
}
