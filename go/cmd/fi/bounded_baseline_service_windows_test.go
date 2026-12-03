// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import "testing"

func TestBoundedBaselineDriveRequiresNativeIdentity(t *testing.T){
 guids:=map[string]string{"C":"native-c","G":"native-g"}
 if got,err:=boundedBaselineDrive(guids,`g:\FI-Test`,"NATIVE-G");err!=nil||got!="G"{t.Fatalf("route %s: %v",got,err)}
 for _,bad:=range []struct{path,guid string}{
  {`C:\FI-Test`,"native-g"},{`Z:\FI-Test`,"native-g"},{`G:relative`,"native-g"},{`G:\FI-Test`,""},{`\\host\share`,"native-g"},
 }{if _,err:=boundedBaselineDrive(guids,bad.path,bad.guid);err==nil{t.Fatalf("unsafe route admitted: %v",bad)}}
}
