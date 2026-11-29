// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package usncapture

import(
    "encoding/json"
    "os"
    "path/filepath"
    "strings"
    "testing"
)

func TestCustodyNativeAnchorNeverRebasesAndRecoversExactLastState(t *testing.T){
    s,dir:=exampleStore(t,DefaultMaxPendingBytes)
    initial:=json.RawMessage(`{"initial":true,"parent":5}`)
    native:=strings.Repeat("a",64)
    if err:=InitializeCustodyAnchor(dir,exampleAnchor(),initial,native);err!=nil{
        t.Fatal(err)
    }
    if err:=InitializeCustodyAnchor(dir,exampleAnchor(),initial,native);err==nil{
        t.Fatal("repeated source custody initialization silently replaced original ancestry")
    }
    got,witness,err:=s.RecoverCustodySnapshot()
    if err!=nil||string(got)!=string(initial)||witness!=native{
        t.Fatalf("initial source custody not recovered: state=%s witness=%s err=%v",got,witness,err)
    }
    // A non-attested v1 source interval is forbidden in a v2 custody queue.
    if err:=s.Append(exampleBatch(exampleAnchor(),100,150));err!=nil{t.Fatal(err)}
    if _,_,err:=s.RecoverCustodySnapshot();err==nil{
        t.Fatal("legacy unfiltered queue interval passed v2 ownership on recovery")
    }
}
func TestCustodyNativeAnchorRejectsMissingCorruptOrWrongCursor(t *testing.T){
    s,dir:=exampleStore(t,DefaultMaxPendingBytes)
    if _,_,err:=s.RecoverCustodySnapshot();err==nil{
        t.Fatal("uninitialized native ownership accepted as FI source")
    }
    state:=json.RawMessage(`{"root":"ntfs-file-id-5"}`)
    wrong:=exampleAnchor()
    wrong.NextUSN="101"
    if err:=InitializeCustodyAnchor(dir,wrong,state,strings.Repeat("a",64));err==nil{
        t.Fatal("an arbitrary USN cursor was accepted as original source anchor")
    }
    if err:=InitializeCustodyAnchor(dir,exampleAnchor(),state,strings.Repeat("a",64));err!=nil{
        t.Fatal(err)
    }
    path:=filepath.Join(dir,custodyAnchorFile)
    bytes,err:=os.ReadFile(path)
    if err!=nil{t.Fatal(err)}
    var anchor CustodyAnchor
    if err:=json.Unmarshal(bytes,&anchor);err!=nil{t.Fatal(err)}
    anchor.InitialStateSHA256=strings.Repeat("b",64)
    edited,err:=json.Marshal(anchor)
    if err!=nil{t.Fatal(err)}
    if err:=os.WriteFile(path,edited,0600);err!=nil{t.Fatal(err)}
    if _,_,err:=s.RecoverCustodySnapshot();err==nil{
        t.Fatal("tampered original native ancestry state silently accepted")
    }
}
