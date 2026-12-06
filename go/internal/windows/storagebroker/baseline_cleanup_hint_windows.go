// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "os"
 "time"
)

const maxBaselineCleanupHints=4096
const baselineCleanupRecheck=time.Minute

// This is not a source identity, authorization or cached retirement
// proof. False matches can only postpone a full guarded check until the
// bounded recheck deadline. In particular, metadata alone never grants
// permission to remove a file or return capacity.
type baselineCleanupHint struct{
 size int64
 modified time.Time
 until time.Time
}

func newBaselineCleanupHint(info os.FileInfo,now time.Time)(baselineCleanupHint,bool){
 if info==nil||!info.Mode().IsRegular()||info.Size()<=0{return baselineCleanupHint{},false}
 return baselineCleanupHint{size:info.Size(),modified:info.ModTime(),until:now.Add(baselineCleanupRecheck)},true
}

func(h baselineCleanupHint) matches(info os.FileInfo,now time.Time)bool{
 return info!=nil&&info.Mode().IsRegular()&&now.Before(h.until)&&
  info.Size()==h.size&&info.ModTime().Equal(h.modified)
}
