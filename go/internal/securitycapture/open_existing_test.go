// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package securitycapture

import(
 "errors"
 "os"
 "path/filepath"
 "testing"
)

func TestExistingSecurityCaptureNeverBootstraps(t *testing.T){
 dir:=t.TempDir()
 anchor:=NewAnchor("source","",true)
 if _,err:=OpenExisting(dir,anchor,MaxSegmentBytes);!errors.Is(err,os.ErrNotExist){t.Fatalf("missing anchor: %v",err)}
 if _,err:=os.Stat(filepath.Join(dir,"anchor.json"));!errors.Is(err,os.ErrNotExist){t.Fatal("runtime created anchor")}
 if _,err:=Open(dir,anchor,MaxSegmentBytes);err!=nil{t.Fatal(err)}
 if _,err:=OpenExisting(dir,anchor,MaxSegmentBytes);err!=nil{t.Fatal(err)}
 if err:=os.Remove(filepath.Join(dir,"anchor.json"));err!=nil{t.Fatal(err)}
 if _,err:=OpenExisting(dir,anchor,MaxSegmentBytes);err==nil{t.Fatal("runtime recreated original anchor")}
}
