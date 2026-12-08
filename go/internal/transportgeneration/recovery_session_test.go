// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportgeneration

import(
 "bytes"
 "strings"
 "testing"
)

func recoverySessionFixture()RecoverySessionOffer{
 d:=testGenerationDescriptor()
 o:=RecoverySessionOffer{Version:RecoverySessionVersion,SourceID:d.SourceID}
 for _,id:=range []string{"20261208T090000.000000000Z-1111111111111111","20261208T090100.000000000Z-2222222222222222","20261208T090200.000000000Z-3333333333333333"}{
  d.GenerationID=id
  o.Members=append(o.Members,Offer{Version:OfferVersion,Descriptor:d,MetadataBytes:100,MetadataSHA256:strings.Repeat("a",64)})
 }
 return o
}
func TestRecoverySessionNegotiatesExactPrefix(t *testing.T){
 o:=recoverySessionFixture()
 var wire bytes.Buffer
 if err:=WriteRecoverySessionOffer(&wire,o);err!=nil{t.Fatal(err)}
 decoded,err:=ReadRecoverySessionOffer(&wire);if err!=nil{t.Fatal(err)}
 c,n,err:=decoded.Bounds();if err!=nil{t.Fatal(err)}
 for _,limits:=range []struct{members int;canonical,transfer uint64;want int}{
  {32,c,n,3},{2,c,n,2},{32,c*2/3,n,2},{32,c,n*2/3,2},{1,c,n,0},{32,0,n,0},
 }{
  d,err:=SelectRecoverySessionPrefix(decoded,limits.members,limits.canonical,limits.transfer)
  if err!=nil||d.AcceptedMembers!=limits.want{t.Fatal(limits,d,err)}
  if err:=WriteRecoverySessionDecision(&wire,d);err!=nil{t.Fatal(err)}
  got,err:=ReadRecoverySessionDecision(&wire)
  if err!=nil||got!=d||got.Matches(o)!=nil{t.Fatal(got,err)}
 }
}
func TestRecoverySessionRejectsChangedMembership(t *testing.T){
 o:=recoverySessionFixture()
 d,err:=SelectRecoverySessionPrefix(o,32,1<<40,1<<40);if err!=nil{t.Fatal(err)}
 for _,change:=range []func(*RecoverySessionOffer){
  func(v *RecoverySessionOffer){v.Members[0],v.Members[1]=v.Members[1],v.Members[0]},
  func(v *RecoverySessionOffer){v.Members[1]=v.Members[0]},
  func(v *RecoverySessionOffer){v.Members[0].Descriptor.SourceID="other"},
  func(v *RecoverySessionOffer){v.Members[0].MetadataSHA256=strings.Repeat("b",64)},
 }{
  bad:=o;bad.Members=append([]Offer(nil),o.Members...);change(&bad)
  if d.Matches(bad)==nil{t.Fatal("changed membership accepted")}
 }
 d.AcceptedMembers=4
 if d.Matches(o)==nil{t.Fatal("expanded membership admitted")}
 d.AcceptedMembers=1
 if d.Matches(o)==nil{t.Fatal("invalid single-member bulk session")}
}
