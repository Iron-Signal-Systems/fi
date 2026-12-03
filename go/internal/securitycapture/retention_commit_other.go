// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//go:build !windows

package securitycapture

import (
 "os"
 "path/filepath"
)

func replaceRetentionFloor(from,to string)error{
 if err:=os.Rename(from,to);err!=nil{return err}
 d,err:=os.Open(filepath.Dir(to));if err!=nil{return err}
 defer d.Close()
 return d.Sync()
}
