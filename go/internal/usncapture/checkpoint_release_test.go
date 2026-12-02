// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import (
 "crypto/sha256"
 "encoding/hex"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)
func TestProcessingReceiptReleaseBindsExactBatchSet(t *testing.T){
 a:=spool.ReleasedBatch{BatchID:"fixture",ManifestSHA256:strings.Repeat("a",64),DataSHA256:strings.Repeat("b",64),RecordCount:2}
 digest:=sha256.Sum256([]byte(a.BatchID+":"+a.DataSHA256))
 r:=processingReceipt{SpoolProof:volumeProofPrefix+hex.EncodeToString(digest[:]),ReleaseMembers:[]spool.ReleasedBatch{a}}
 if err:=validateProcessingRelease(r);err!=nil{t.Fatal(err)}
 r.ReleaseMembers[0].DataSHA256=strings.Repeat("c",64)
 if err:=validateProcessingRelease(r);err==nil{t.Fatal("altered source batch accepted")}
 r.ReleaseMembers=[]spool.ReleasedBatch{a,a}
 if err:=validateProcessingRelease(r);err==nil{t.Fatal("duplicate release membership accepted")}
 r.ReleaseMembers=nil
 if err:=validateProcessingRelease(r);err==nil{t.Fatal("missing release membership accepted")}
}
