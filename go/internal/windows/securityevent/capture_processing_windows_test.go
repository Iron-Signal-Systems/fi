// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package securityevent

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Iron-Signal-Systems/fi/go/internal/securitycapture"
	"github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
	"github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func captureProcessingFixture(t *testing.T) (*securitycapture.Store, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := securitycapture.Open(filepath.Join(dir, "raw"),
		securitycapture.NewAnchor("source", "", true), securitycapture.MaxSegmentBytes)
	if err != nil { t.Fatal(err) }
	batch := securitycapture.Batch{
		BookmarkXML: `<BookmarkList><Bookmark Channel="Security" RecordId="1" IsCurrent="true"/></BookmarkList>`,
		Events: []securitycapture.Event{{RawXML: `<Event><System><Channel>Security</Channel><EventRecordID>1</EventRecordID></System></Event>`, CapturedUTC: time.Now().UTC()}},
	}
	if err := store.Append(batch); err != nil { t.Fatal(err) }
	return store, filepath.Join(dir, "processing.json")
}

func captureProcessingMember() spool.ReleasedBatch {
	return spool.ReleasedBatch{BatchID: "test-1", ManifestSHA256: strings.Repeat("a", 64),
		DataSHA256: strings.Repeat("b", 64), RecordCount: 1}
}

func captureProcessingTestTransaction(t *testing.T, p *CaptureProcessor) captureProcessingTransaction {
	t.Helper()
	_, next, ok, err := p.store.ReadNext(p.current.Cursor)
	if err != nil || !ok { t.Fatalf("read next: %v %v", ok, err) }
	return captureProcessingTransaction{
		Version: captureProcessingVersion, Before: p.current,
		After: captureProcessingCheckpoint{captureProcessingVersion, p.current.AnchorSHA256, next},
		Members: []spool.ReleasedBatch{captureProcessingMember()},
	}
}

func TestCaptureProcessingRecoveryAfterReleaseFailure(t *testing.T) {
	store, path := captureProcessingFixture(t)
	if _, err := OpenCaptureProcessor(store, path, false, func([]spool.ReleasedBatch) error { return nil }); err == nil {
		t.Fatal("accepted unauthorized bootstrap")
	}
	releaseFailure := errors.New("injected release failure")
	p, err := OpenCaptureProcessor(store, path, true, func([]spool.ReleasedBatch) error { return releaseFailure })
	if err != nil { t.Fatal(err) }
	tx := captureProcessingTestTransaction(t, p)
	if err := writeCaptureProcessing(p.pending(), tx); err != nil { t.Fatal(err) }
	if err := p.recover(); !errors.Is(err, releaseFailure) { t.Fatalf("release failure: %v", err) }
	if p.Cursor() != tx.After.Cursor { t.Fatal("checkpoint not durable before release") }
	if _, err := os.Stat(p.pending()); err != nil { t.Fatal(err) }
	calls := 0
	p, err = OpenCaptureProcessor(store, path, false, func(m []spool.ReleasedBatch) error {
		calls++
		if len(m) != 1 || m[0] != tx.Members[0] { t.Fatal("release membership changed") }
		return nil
	})
	if err != nil || calls != 1 { t.Fatalf("recover: %v calls=%d", err, calls) }
	if p.Cursor() != tx.After.Cursor || store.Cursor().Sequence != 1 { t.Fatal("cursor identity changed") }
	if _, err := os.Stat(p.pending()); !errors.Is(err, os.ErrNotExist) { t.Fatal("pending transaction not retired") }
}

func TestCaptureProcessingRejectsWrongBoundaryAndMembership(t *testing.T) {
	store, path := captureProcessingFixture(t)
	p, err := OpenCaptureProcessor(store, path, true, func([]spool.ReleasedBatch) error { t.Fatal("unexpected release"); return nil })
	if err != nil { t.Fatal(err) }
	tx := captureProcessingTestTransaction(t, p)
	bad := tx
	bad.After.Cursor.SHA256 = "wrong"
	if err := p.validateTransaction(bad); err == nil { t.Fatal("accepted wrong raw hash") }
	bad = tx
	bad.Members = append(bad.Members, bad.Members[0])
	if err := p.validateTransaction(bad); err == nil { t.Fatal("accepted duplicate membership") }
	bad = tx
	bad.Selected = 1
	if err := p.validateTransaction(bad); err == nil { t.Fatal("accepted missing coverage") }
	if p.Cursor() != store.InitialCursor() { t.Fatal("validation advanced processing cursor") }
	if err := writeCaptureProcessing(p.pending(), tx); err != nil { t.Fatal(err) }
	if err := os.Remove(path); err != nil { t.Fatal(err) }
	if _, err := OpenCaptureProcessor(store, path, true, func([]spool.ReleasedBatch) error { return nil }); err == nil {
		t.Fatal("reinitialized checkpoint with pending transaction")
	}
}

func TestAccountedSecurityCheckpointAdmissionBeforeBootstrapAndReplacement(t *testing.T){
 store,path:=captureProcessingFixture(t)
 deny:=true
 denied:=errors.New("capacity denied")
 var charged uint64
 reservations:=0
 a:=capturecapacity.Authority{
  Reserve:func(n uint64)(func(uint64)error,error){
   reservations++
   if deny{return nil,denied}
   return func(growth uint64)error{if growth>n{t.Fatal("growth exceeds reservation")};charged+=growth;return nil},nil
  },
  Poison:func()error{t.Fatal("ordinary admission denied poisoned");return nil},
 }
 release:=func([]spool.ReleasedBatch)error{return nil}
 if _,err:=openBoundCaptureProcessor(store,path,true,release,false,nil,&a,nil);!errors.Is(err,denied){t.Fatalf("bootstrap: %v",err)}
 if _,err:=os.Stat(path);!errors.Is(err,os.ErrNotExist){t.Fatal("denied bootstrap wrote checkpoint")}
 deny=false
 p,err:=openBoundCaptureProcessor(store,path,true,release,false,nil,&a,nil)
 if err!=nil{t.Fatal(err)}
 info,err:=os.Stat(path)
 if err!=nil||charged!=uint64(info.Size()){t.Fatalf("initial charge %d %v",charged,err)}
 tx:=captureProcessingTestTransaction(t,p)
 if err:=p.writeProcessing(p.pending(),tx,captureProcessingLimit);err!=nil{t.Fatal(err)}
 deny=true
 if err:=p.recover();!errors.Is(err,denied){t.Fatalf("checkpoint denial: %v",err)}
 if p.Cursor()!=tx.Before.Cursor{t.Fatal("denied checkpoint advanced")}
 if _,err:=os.Stat(p.pending());err!=nil{t.Fatal("pending transaction lost")}
 deny=false
 if err:=p.recover();err!=nil{t.Fatal(err)}
 if p.Cursor()!=tx.After.Cursor||reservations!=5{t.Fatalf("recovery: %d reservations",reservations)}
}
