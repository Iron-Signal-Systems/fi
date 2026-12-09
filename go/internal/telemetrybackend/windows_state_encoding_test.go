// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package telemetrybackend

import("reflect";"testing")

func TestPublisherFixedSlotExactAndBounded(t *testing.T){
 s,_,i:=windowsPublisherFixture()
 a,err:=encodePublisherSlot(s.state);if err!=nil{t.Fatal(err)}
 s.state.Pending=i
 b,err:=encodePublisherSlot(s.state);if err!=nil{t.Fatal(err)}
 if len(a)!=WindowsPublisherSlotBytes||len(b)!=len(a){t.Fatal("variable allocation")}
 got,err:=decodePublisherSlot(b,s.state.Host,s.state.Service)
 if err!=nil||!reflect.DeepEqual(got,s.state){t.Fatal("state differs",err)}
 if _,err:=decodePublisherSlot(b,s.state.Host,"FISender");err==nil{t.Fatal("foreign service accepted")}
 for _,at:=range []int{0,8,publisherSlotHeader,len(b)-1}{
  x:=append([]byte(nil),b...);x[at]^=1
  if _,err:=decodePublisherSlot(x,s.state.Host,s.state.Service);err==nil{t.Fatal("corruption accepted",at)}
 }
 if _,err:=decodePublisherSlot(b[:len(b)-1],s.state.Host,s.state.Service);err==nil{t.Fatal("truncated state accepted")}
}
