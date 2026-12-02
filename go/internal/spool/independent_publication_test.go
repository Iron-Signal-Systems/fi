// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package spool

import (
 "crypto/sha256"
 "encoding/hex"
 "os"
 "path/filepath"
 "strings"
 "testing"
)

func TestIndependentCopyCreatesDistinctObjectAndRecoversPartialCopy(t *testing.T){
 work,dir:=t.TempDir(),t.TempDir()
 src,dst:=filepath.Join(work,"private"),filepath.Join(dir,"published")
 raw:=[]byte("verified original bytes\n")
 if err:=os.WriteFile(src,raw,0600);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(dst+".fi-publish-open",raw[:3],0600);err!=nil{t.Fatal(err)}
 sum:=sha256.Sum256(raw)
 proof,err:=independentCopyPrepared(src,dst,int64(len(raw)),hex.EncodeToString(sum[:]))
 if err!=nil{t.Fatal(err)}
 original,err:=os.Stat(src)
 if err!=nil{t.Fatal(err)}
 if os.SameFile(original,proof){t.Fatal("private object was renamed instead of independently created")}
 if _,err:=os.Stat(dst);!os.IsNotExist(err){t.Fatal("copy visible before promotion")}
 if err:=independentPromoteCopy(dst,proof);err!=nil{t.Fatal(err)}
 if _,err:=independentCopyPrepared(src,dst,int64(len(raw)),hex.EncodeToString(sum[:]));err!=nil{t.Fatal(err)}
 if _,err:=independentCopyPrepared(src,dst,int64(len(raw)),strings.Repeat("0",64));err==nil{t.Fatal("changed expected hash accepted")}
 if got,err:=os.ReadFile(src);err!=nil||string(got)!=string(raw){t.Fatal("original private data was modified")}
}
