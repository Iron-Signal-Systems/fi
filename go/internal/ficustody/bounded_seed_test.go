// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import (
 "reflect"
 "testing"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
)
func TestMergeBoundedNativeSeedDisjointAncestry(t *testing.T){
 a:=Snapshot{Volume:fixtureVolume(),Root:fixtureIdentity("5"),Directories:[]DirectoryEdge{{fixtureIdentity("10"),fixtureIdentity("5")}},Tainted:[]records.NTFSObjectIdentity{fixtureIdentity("20")}}
 b:=Snapshot{Volume:fixtureVolume(),Root:fixtureIdentity("6"),Directories:[]DirectoryEdge{{fixtureIdentity("11"),fixtureIdentity("6")}},Tainted:[]records.NTFSObjectIdentity{fixtureIdentity("20")}}
 out,err:=mergeNativeCustodySeeds([]Snapshot{a,b},4)
 if err!=nil||out.Root!=a.Root||len(out.AdditionalRoots)!=1||out.AdditionalRoots[0]!=b.Root||len(out.Directories)!=2||len(out.Tainted)!=1{t.Fatalf("merged: %+v %v",out,err)}
 again,err:=mergeNativeCustodySeeds([]Snapshot{a,b},4)
 if err!=nil||!reflect.DeepEqual(out,again){t.Fatal("merge not deterministic")}
 if _,err:=mergeNativeCustodySeeds([]Snapshot{a,b},3);err==nil{t.Fatal("incomplete seed admitted")}
 for name,change:=range map[string]func(*Snapshot){
  "duplicate root":func(s *Snapshot){s.Root=a.Root},
  "foreign volume":func(s *Snapshot){s.Volume.VolumeSerial="777"},
  "overlap":func(s *Snapshot){s.Directories=[]DirectoryEdge{{fixtureIdentity("10"),s.Root}}},
  "wrong parent":func(s *Snapshot){s.Directories=[]DirectoryEdge{{fixtureIdentity("11"),a.Root}}},
  "cycle":func(s *Snapshot){s.Directories=[]DirectoryEdge{{fixtureIdentity("11"),fixtureIdentity("12")},{fixtureIdentity("12"),fixtureIdentity("11")}}},
  "tainted root":func(s *Snapshot){s.Tainted=[]records.NTFSObjectIdentity{a.Root}},
 }{
  t.Run(name,func(t *testing.T){bad:=b;change(&bad);if _,err:=mergeNativeCustodySeeds([]Snapshot{a,bad},16);err==nil{t.Fatal("unverified seed admitted")}})
 }
}
