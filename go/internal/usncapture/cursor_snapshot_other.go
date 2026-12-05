// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build !windows

package usncapture

import (
 "io"
 "os"
)

func readCursorSnapshot(path string)([]byte,error){
 f,err:=os.Open(path)
 if err!=nil{return nil,err}
 defer f.Close()
 raw,err:=io.ReadAll(io.LimitReader(f,maxEnvelopeBytes+1))
 if err!=nil{return nil,err}
 if int64(len(raw))>maxEnvelopeBytes{return nil,ErrCorrupt}
 return raw,nil
}
