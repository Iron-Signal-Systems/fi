// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package spool

import (
	"context"
	"encoding/json"
	"errors"
 "fmt"
	"os"
 "path/filepath"
	"strings"
	"testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
)

func TestReservedUSNGroupUsesActualPartitionPeak(t *testing.T) {
	records := []ReplayRecord{{Kind: "a", ScopeID: "scope", Payload: json.RawMessage(`{"x":1}`)}, {Kind: "b", ScopeID: "scope", Payload: json.RawMessage(`{"x":2}`)}}
	policy := Policy{MaxBatchRecords: 1, TargetBatchBytes: 128 << 20, MaxRecordBytes: 64 << 20}
	plan, peak, err := planReservedGroup(records, policy)
	if err != nil || len(plan) != 2 {
		t.Fatalf("plan=%+v peak=%d err=%v", plan, peak, err)
	}
	if plan[0].first != 0 || plan[0].end != 1 || plan[1].first != 1 || plan[1].end != 2 {
		t.Fatal("group lost record membership")
	}
	if peak != plan[0].peak+plan[1].peak || peak >= 8<<20 {
		t.Fatalf("reserved configured target instead of actual bytes: %d", peak)
	}
}
func TestReservedUSNGroupRejectsOversizedRecordBeforeMutation(t *testing.T) {
	policy := Policy{MaxBatchRecords: 10, TargetBatchBytes: 128 << 20, MaxRecordBytes: 1}
	_, _, err := planReservedGroup([]ReplayRecord{{Kind: "a", ScopeID: "s", Payload: json.RawMessage(`{}`)}}, policy)
	if !errors.Is(err, ErrRecordTooLarge) {
		t.Fatalf("expected record limit denial: %v", err)
	}
}

func TestReservedUSNGroupDenialPrecedesIntentAndPublication(t *testing.T) {
	denied := errors.New("fixture capacity denied")
	allow := false
	reserved, settled, begins := 0, 0, 0
	var peak, used uint64
	lane := explicitLaneFixture(t, BatchCapacityAuthority{
		Reserve: func(n uint64) (func(uint64) error, error) {
			reserved++
			if !allow {
				return nil, denied
			}
			peak = n
			return func(actual uint64) error { settled++; used = actual; return nil }, nil
		},
		Poison: func() error { t.Fatal("unexpected capacity poison"); return nil },
	})
	identity := CollectorIdentity{ExecutablePath: "fixture", ExecutableSHA256: strings.Repeat("a", 64)}
	records := []ReplayRecord{{Kind: "fixture", ScopeID: "scope", Payload: json.RawMessage(`{"x":1}`)}}
	begin := func() error { begins++; return nil }
	if _, attempted, err := lane.publishReservedGroup(context.Background(), identity, records, begin); attempted || !errors.Is(err, denied) {
		t.Fatalf("intent attempted on denied reservation: %v %v", attempted, err)
	}
	entries, err := os.ReadDir(lane.policy.Directory)
	if err != nil || len(entries) != 0 || begins != 0 || settled != 0 {
		t.Fatal("denied group mutated custody")
	}
	allow = true
	batches, attempted, err := lane.publishReservedGroup(context.Background(), identity, records, begin)
	if err != nil || !attempted || len(batches) != 1 || begins != 1 || reserved != 2 || settled != 1 || used == 0 || used > peak {
		t.Fatalf("group failed: batches=%d attempted=%t begins=%d reserved=%d settled=%d used=%d peak=%d err=%v", len(batches), attempted, begins, reserved, settled, used, peak, err)
	}
	v, err := VerifyManifest(batches[0].ManifestPath)
	if err != nil || !v.Verified {
		t.Fatalf("manifest: %v", err)
	}
	entries, err = os.ReadDir(lane.policy.ReleaseDirectory)
	if err != nil || len(entries) != 0 {
		t.Fatal("publication made group eligible before checkpoint proof")
	}
}

func TestConfiguredReservedGroupMaximum(t *testing.T) {
	policy := Policy{MaxBatchRecords: 10, TargetBatchBytes: 4096, MaxRecordBytes: 4096}
	records := []ReplayRecord{{Kind: "a", ScopeID: "s", Payload: json.RawMessage(`{"value":1}`)}}
	if _, _, err := planReservedGroup(records, policy, 1); !errors.Is(err, ErrReservedGroupTooLarge) {
		t.Fatalf("configured group maximum ignored: %v", err)
	}
	if _, _, err := planReservedGroup(records, policy, 4096); err != nil {
		t.Fatal(err)
	}
	if _, _, err := planReservedGroup(records, policy, MaxReservedGroupDataBytes+1); !errors.Is(err, ErrBatchCapacityAuthority) {
		t.Fatalf("ceiling ignored: %v", err)
	}
}
func TestConfiguredStreamingTargetDoesNotChangeReplayPolicy(t *testing.T) {
	fixture := explicitLaneFixture(t, BatchCapacityAuthority{
		Reserve: func(uint64) (func(uint64) error, error) { return func(uint64) error { return nil }, nil },
		Poison:  func() error { t.Fatal("unexpected poison"); return nil },
	})
	lane, err := NewAccountedLane(fixture.policy, fixture.capacity, 2048)
	if err != nil {
		t.Fatal(err)
	}
	w, err := lane.NewWriter(CollectorIdentity{ExecutablePath: "fixture", ExecutableSHA256: strings.Repeat("a", 64)})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Abandon()
	if w.targetBatchBytes != 2048 || lane.ReplayLimits().TargetBatchBytes != 4096 {
		t.Fatal("streaming override changed frozen replay policy or was ignored")
	}
	if _, err := NewAccountedLane(fixture.policy, fixture.capacity, 4097); !errors.Is(err, ErrBatchCapacityAuthority) {
		t.Fatalf("unsafe streaming target accepted: %v", err)
	}
}


func TestReservedObservationTransactionAdmitsBeforeIntentAndRelease(t *testing.T){
 denied:=errors.New("fixture capacity denied")
 allow:=false
 reserved,settled,begins,commits:=0,0,0,0
 var peak,used uint64
 lane:=explicitLaneFixture(t,BatchCapacityAuthority{
  Reserve:func(n uint64)(func(uint64)error,error){
   reserved++
   if !allow{return nil,denied}
   peak=n
   return func(actual uint64)error{settled++;used=actual;return nil},nil
  },
  Poison:func()error{t.Fatal("unexpected capacity poison");return nil},
 })
 id:=CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)}
 records:=[]ReplayRecord{{Kind:"fixture",ScopeID:"scope",Payload:json.RawMessage(`{"x":1}`)}}
 metadata:=func(a capturecapacity.Authority)error{
  finish,err:=a.Begin(32);if err!=nil{return err};return finish(16)
 }
 begin:=func(a capturecapacity.Authority)error{begins++;return metadata(a)}
 commit:=func(b []FinalizedBatch,a capturecapacity.Authority,release func([]ReleasedBatch)error)error{
  commits++
  if len(b)!=1{t.Fatal("missing exact batch")}
  if err:=metadata(a);err!=nil{return err}
  m,err:=ReleasedBatchReference(b[0].ManifestPath,b[0].ManifestSHA256,b[0].Manifest.DataSHA256,b[0].Manifest.RecordCount)
  if err!=nil{return err}
  return release([]ReleasedBatch{m})
 }
 if err:=lane.publishReservedTransaction(context.Background(),id,records,func(int)(uint64,error){return 64,nil},begin,commit);!errors.Is(err,denied){t.Fatal(err)}
 if begins!=0||commits!=0||settled!=0{t.Fatal("denied transaction mutated state")}
 allow=true
 if err:=lane.publishReservedTransaction(context.Background(),id,records,func(int)(uint64,error){return 64,nil},begin,commit);err!=nil{t.Fatal(err)}
 if reserved!=2||settled!=1||begins!=1||commits!=1||used==0||used>peak{t.Fatalf("reservation lifecycle: %d %d %d %d %d/%d",reserved,settled,begins,commits,used,peak)}
 if peak>=3<<20{t.Fatalf("small transaction reserved maximum metadata: %d",peak)}
 entries,err:=os.ReadDir(lane.policy.ReleaseDirectory)
 if err!=nil||len(entries)!=1{t.Fatal("committed release missing",err)}
}


func TestReservedObservationTransactionNoWorkUsesOneReservation(t *testing.T){
 reserved,settled:=0,0
 lane:=explicitLaneFixture(t,BatchCapacityAuthority{
  Reserve:func(n uint64)(func(uint64)error,error){
   reserved++
   if n!=64{t.Fatalf("no-work reservation: %d",n)}
   return func(actual uint64)error{
    settled++
    if actual!=32{t.Fatalf("no-work growth: %d",actual)}
    return nil
   },nil
  },
  Poison:func()error{t.Fatal("unexpected no-work poison");return nil},
 })
 id:=CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)}
 write:=func(a capturecapacity.Authority)error{
  finish,err:=a.Begin(32);if err!=nil{return err};return finish(16)
 }
 err:=lane.publishReservedTransaction(context.Background(),id,nil,func(n int)(uint64,error){if n!=0{t.Fatal("no-work plan has batches")};return 64,nil},write,
  func(b []FinalizedBatch,a capturecapacity.Authority,release func([]ReleasedBatch)error)error{
   if len(b)!=0{t.Fatal("no-work transaction published data")}
   if err:=write(a);err!=nil{return err}
   return release(nil)
  })
 if err!=nil||reserved!=1||settled!=1{t.Fatalf("no-work transaction: %v %d/%d",err,reserved,settled)}
}


func TestReleaseMembershipReservationBoundsMaximumValidEncoding(t *testing.T){
 for _,count:=range []int{1,16,MaxCheckpointReleaseMembers}{
  members:=make([]ReleasedBatch,count)
  for i:=range members{
   suffix:=fmt.Sprintf("%04d",i)
   members[i]=ReleasedBatch{BatchID:strings.Repeat("a",160-len(suffix))+suffix,ManifestSHA256:strings.Repeat("a",64),DataSHA256:strings.Repeat("b",64),RecordCount:int(^uint(0)>>1)}
  }
  raw,_,err:=releaseEncoding(members);if err!=nil{t.Fatal(err)}
  bound,err:=releaseReservationBound(count)
  if err!=nil||bound<uint64(len(raw))||bound>uint64(len(raw))+16{t.Fatalf("count %d: bound=%d actual=%d err=%v",count,bound,len(raw),err)}
 }
 if b,err:=releaseReservationBound(0);err!=nil||b!=0{t.Fatal("no-work release reserved storage",b,err)}
 if _,err:=ReleaseMembershipBytesBound(MaxCheckpointReleaseMembers+1);err==nil{t.Fatal("unbounded member count accepted")}
}


func TestSpilloverPublicationUsesPhysicalPoolAndReturnsToWorking(t *testing.T){
 denied:=errors.New("fixture working capacity full")
 uncertain:=errors.New("fixture ambiguous reservation")
 workingFull:=true
 fatal:=false
 var workingUsed,poolUsed uint64
 lane:=explicitLaneFixture(t,BatchCapacityAuthority{
  Reserve:func(n uint64)(func(uint64)error,error){
   if fatal{return nil,uncertain}
   if workingFull&&n>1<<20{return nil,denied}
   return func(actual uint64)error{workingUsed+=actual;return nil},nil
  },
  Poison:func()error{t.Fatal("working poison");return nil},
 })
 alt:=explicitLaneFixture(t,BatchCapacityAuthority{
  Reserve:func(n uint64)(func(uint64)error,error){return func(actual uint64)error{poolUsed+=actual;return nil},nil},
  Poison:func()error{t.Fatal("pool poison");return nil},
 })
 if err:=lane.BindSpillover(alt.policy.Directory,alt.capacity,func(e error)bool{return e==denied});err!=nil{t.Fatal(err)}
 id:=CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)}
 records:=[]ReplayRecord{{Kind:"fixture",ScopeID:"scope",Payload:json.RawMessage(`{"x":1}`)}}
 checkpoint:=func(a capturecapacity.Authority)error{f,e:=a.Begin(32);if e!=nil{return e};return f(16)}
 var out []FinalizedBatch
 var begins int
 publish:=func()error{return lane.publishReservedTransaction(context.Background(),id,records,func(int)(uint64,error){return 64,nil},func(a capturecapacity.Authority)error{begins++;return checkpoint(a)},func(b []FinalizedBatch,a capturecapacity.Authority,release func([]ReleasedBatch)error)error{
  out=b
  if err:=checkpoint(a);err!=nil{return err}
  m,err:=ReleasedBatchReference(b[0].ManifestPath,b[0].ManifestSHA256,b[0].Manifest.DataSHA256,b[0].Manifest.RecordCount);if err!=nil{return err}
  return release([]ReleasedBatch{m})
 })}
 if err:=publish();err!=nil{t.Fatal(err)}
 pool,err:=PhysicalSpoolDir(alt.policy.Directory);if err!=nil{t.Fatal(err)}
 working,err:=PhysicalSpoolDir(lane.policy.Directory);if err!=nil{t.Fatal(err)}
 if len(out)!=1||filepath.Dir(out[0].DataPath)!=pool||workingUsed==0||poolUsed==0||begins!=1{t.Fatal("wrong physical/accounting destination")}
 if got,err:=ReadCheckpointReleases(lane.policy.ReleaseDirectory);err!=nil||len(got)!=1{t.Fatal("working release absent",err)}
 if got,err:=os.ReadDir(working);err!=nil||len(got)!=0{t.Fatal("spillover wrote working payload",err)}
 w,err:=lane.NewWriter(id);if err!=nil{t.Fatal(err)}
 if err:=w.Append("fixture","scope",map[string]int{"x":2});err!=nil{t.Fatal(err)}
 if err:=w.Flush();err!=nil{t.Fatal(err)}
 if got:=w.FinalizedBatches();len(got)!=1||filepath.Dir(got[0].DataPath)!=pool{t.Fatal("streaming did not spill")}
 workingFull=false
 if err:=w.Append("fixture","scope",map[string]int{"x":3});err!=nil{t.Fatal(err)}
 if err:=w.Close();err!=nil{t.Fatal(err)}
 if got:=w.FinalizedBatches();len(got)!=2||filepath.Dir(got[1].DataPath)!=working{t.Fatal("streaming failed to return working")}
 if err:=publish();err!=nil||filepath.Dir(out[0].DataPath)!=working{t.Fatal("group failed to return working",err)}
 prior:=poolUsed
 fatal=true
 if err:=publish();!errors.Is(err,uncertain)||poolUsed!=prior||begins!=2{t.Fatal("uncertain failure switched route",err)}
}
