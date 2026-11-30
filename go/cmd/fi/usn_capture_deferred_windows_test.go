// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import(
 "context"
 "errors"
 "encoding/json"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

func deferredWindowsIdentity(n string)records.NTFSObjectIdentity{
 return records.NTFSObjectIdentity{
  MethodVersion:"ntfs-file-id/1",
  FileReferenceNumber:n,SequenceNumber:"1",
 }
}
func deferredWindowsChange(file,parent,usn string)records.USNChangeObservation{
 return records.USNChangeObservation{
  MajorVersion:"2",MinorVersion:"0",
  FileIdentity:deferredWindowsIdentity(file),
  ParentIdentity:deferredWindowsIdentity(parent),
  USN:usn,Timestamp:"2026-11-29T20:09:00.000000000Z",
  ReasonRaw:"2",SourceInfoRaw:"0",SecurityID:"0",
  FileAttributesRaw:"32",FileNameUTF16LEBase64URL:"ZgA",
  ReasonNames:[]string{},
 }
}
func nativeDeferredWindowsSource(t *testing.T)(*usncapture.Store,*ficustody.DeferredCapture,records.USNJournalState){
 t.Helper()
 volume:=records.VolumeIdentity{
  MethodVersion:"ntfs-volume/1",
  VolumeGUID:`\\?\Volume{11111111-2222-3333-4444-555555555555}\`,
  VolumeSerial:"3",
 }
 scope,err:=usncapture.VolumeCaptureScopeID(volume)
 if err!=nil{t.Fatal(err)}
 anchor:=usncapture.Cursor{
  Version:usncapture.SchemaVersion,
  ScopeID:scope,JournalID:"20",VolumeIdentity:volume,NextUSN:"100",
 }
 dir:=filepath.Join(t.TempDir(),"capture")
 if err:=usncapture.Initialize(dir,anchor);err!=nil{t.Fatal(err)}
 store,err:=usncapture.Open(dir,usncapture.DefaultMaxPendingBytes)
 if err!=nil{t.Fatal(err)}
 initial:=ficustody.Snapshot{
  Volume:volume,Root:deferredWindowsIdentity("5"),
  Directories:[]ficustody.DirectoryEdge{{
   Directory:deferredWindowsIdentity("10"),
   Parent:deferredWindowsIdentity("5"),
  }},
 }
 originalState,err:=json.Marshal(initial)
 if err!=nil{t.Fatal(err)}
 if err:=usncapture.InitializeCustodyAnchor(dir,anchor,originalState,strings.Repeat("a",64));err!=nil{t.Fatal(err)}
 source,err:=ficustody.NewDeferredCapture(
  scope,"20","100",strings.Repeat("a",64),initial,
 )
 if err!=nil{t.Fatal(err)}
 journal:=records.USNJournalState{
  ObservedAt:"2026-11-29T20:09:00.000000000Z",
  CollectionMethod:"WindowsNTFSUSNJournalV0",
  ScopeID:scope,VolumeIdentity:volume,JournalID:"20",
  FirstUSN:"90",NextUSN:"180",LowestValidUSN:"0",
  MaxUSN:"999999",MaximumSize:"4294967296",AllocationDelta:"1073741824",
 }
 return store,source,journal
}
func TestV2WindowsDeferredJournalOnlyWritesForRetainedServerActivity(t *testing.T){
 store,source,journal:=nativeDeferredWindowsSource(t)
 reads:=0
 query:=func(context.Context,string,string)(records.USNJournalState,error){
  return journal,nil
 }
 read:=func(_ context.Context,scope,root,start string)(records.USNReadBatch,error){
  reads++
  end:="180"
  recordsForBatch:=[]records.USNChangeObservation{
   deferredWindowsChange("40","1","150"),
  }
  if start=="100"{
   end="140"
   recordsForBatch=[]records.USNChangeObservation{
    deferredWindowsChange("20","10","110"),
   }
  }else if start!="140"{t.Fatalf("unexpected broker start %q",start)}
  return records.USNReadBatch{
   ObservedAt:journal.ObservedAt,
   CollectionMethod:journal.CollectionMethod,
   ScopeID:scope,VolumeIdentity:journal.VolumeIdentity,JournalID:journal.JournalID,
   StartUSN:start,NextUSN:end,Records:recordsForBatch,
  },nil
 }
 for pass:=0;pass<2;pass++{
  worked,err:=captureUSNDeferredOnceWithReaders(context.Background(),
    journal.ScopeID,`G:\`,store,source,query,read)
  if err!=nil||!worked{t.Fatalf("pass %d: %v",pass,err)}
 }
 if reads!=2||store.CaptureCursor().NextUSN!="180"||
    store.ProcessingCursor().NextUSN!="100"{
  t.Fatalf("source lost original interval or conflated capture/processed cursors")
 }
 seg,ok,err:=store.Next()
 if err!=nil||!ok||seg.Exclusion==nil{
  t.Fatalf("v2 signed excluded source was not durably stored: %v",err)
 }
 if seg.Exclusion.OriginalRecordCount!=2||
    seg.Exclusion.ExcludedRecordCount!=1||
    seg.Exclusion.RetainedRecordCount!=1{
  t.Fatalf("source v2 lost USN event accounting: %+v",seg.Exclusion)
 }
 worked,err:=captureUSNDeferredOnceWithReaders(context.Background(),
  journal.ScopeID,`G:\`,store,source,query,read)
 if worked||err!=nil||reads!=2{
  t.Fatalf("idle source created an FI write/extra journal read: %v",err)
 }
}
func TestV2WindowsDeferredJournalRolloverFailsWithoutFakingRecovery(t *testing.T){
 store,source,journal:=nativeDeferredWindowsSource(t)
 query:=func(context.Context,string,string)(records.USNJournalState,error){return journal,nil}
 read:=func(_ context.Context,scope,root,start string)(records.USNReadBatch,error){
  return records.USNReadBatch{
   ObservedAt:journal.ObservedAt,CollectionMethod:journal.CollectionMethod,
   ScopeID:scope,VolumeIdentity:journal.VolumeIdentity,JournalID:journal.JournalID,
   StartUSN:start,NextUSN:"140",Records:[]records.USNChangeObservation{
    deferredWindowsChange("20","10","110"),
   },
  },nil
 }
 if ok,err:=captureUSNDeferredOnceWithReaders(context.Background(),
    journal.ScopeID,`G:\`,store,source,query,read);err!=nil||!ok{t.Fatal(err)}
 if store.CaptureCursor().NextUSN!="100"||source.VolatileUSN()!="140"{
  t.Fatal("FI-only read unexpectedly persisted its source cursor")
 }
 journal.FirstUSN="120"
 called:=false
 _,err:=captureUSNDeferredOnceWithReaders(context.Background(),
  journal.ScopeID,`G:\`,store,source,query,
  func(context.Context,string,string,string)(records.USNReadBatch,error){
   called=true;return records.USNReadBatch{},nil
  })
 if !errors.Is(err,usncapture.ErrGap)||called{
  t.Fatalf("source claimed complete despite nonreplayable FI-only interval: %v",err)
 }
}


func TestFIv1LiveJournalHeadGrowthDoesNotStopNativeCVolumeSource(t *testing.T) {
    store, source, journal := nativeDeferredWindowsSource(t)
    journal.NextUSN = "120"
    queries := 0
    query := func(context.Context,string,string)(records.USNJournalState,error) {
        queries++
        state := journal
        if queries == 2 { state.NextUSN = "200" }
        return state,nil
    }
    reads := 0
    read := func(_ context.Context,scope,root,start string)(records.USNReadBatch,error) {
        reads++
        if start != "100" { t.Fatalf("unexpected source cursor %q",start) }
        return records.USNReadBatch{
            ObservedAt:journal.ObservedAt,CollectionMethod:journal.CollectionMethod,
            ScopeID:scope,VolumeIdentity:journal.VolumeIdentity,JournalID:journal.JournalID,
            StartUSN:start,NextUSN:"180",
            Records:[]records.USNChangeObservation{deferredWindowsChange("40","1","150")},
        },nil
    }
    advanced,err := captureUSNDeferredOnceWithReaders(context.Background(),
        journal.ScopeID,`C:\`,store,source,query,read)
    if err!=nil || !advanced || queries!=2 || reads!=1 {
        t.Fatalf("live NTFS growth falsely rejected: advanced=%t err=%v queries=%d reads=%d",
            advanced,err,queries,reads)
    }
    if store.CaptureCursor().NextUSN!="180" ||
        store.ProcessingCursor().NextUSN!="100" ||
        source.VolatileUSN()!="180" || source.DurableUSN()!="180" {
        t.Fatalf("growing journal did not retain original durable segment")
    }
    segment,ok,err:=store.Next()
    if err!=nil || !ok || segment.Exclusion==nil ||
        segment.Exclusion.OriginalRecordCount!=1 {
        t.Fatalf("growing source journal lost original conservation evidence: %v",err)
    }
}

func TestFIv1LiveJournalGrowthFIOnlyReadRemainsVolatile(t *testing.T) {
    store,source,journal:=nativeDeferredWindowsSource(t)
    journal.NextUSN="120"
    queries:=0
    query:=func(context.Context,string,string)(records.USNJournalState,error) {
        queries++
        after:=journal
        if queries==2 { after.NextUSN="190" }
        return after,nil
    }
    read:=func(_ context.Context,scope,root,start string)(records.USNReadBatch,error){
        return records.USNReadBatch{
            ObservedAt:journal.ObservedAt,CollectionMethod:journal.CollectionMethod,
            ScopeID:scope,VolumeIdentity:journal.VolumeIdentity,JournalID:journal.JournalID,
            StartUSN:start,NextUSN:"180",
            Records:[]records.USNChangeObservation{deferredWindowsChange("20","10","110")},
        },nil
    }
    worked,err:=captureUSNDeferredOnceWithReaders(context.Background(),
        journal.ScopeID,`C:\`,store,source,query,read)
    if err!=nil||!worked||queries!=2{
        t.Fatalf("normal concurrent FI-only window rejected: %v queries=%d",err,queries)
    }
    if source.VolatileUSN()!="180"||source.DurableUSN()!="100"||
        store.CaptureCursor().NextUSN!="100"{
        t.Fatal("FI-only window was silently reported as durable original source")
    }
    if _,found,err:=store.Next();err!=nil||found{
        t.Fatalf("FI-only source should not create an unverified retained spool: %v",err)
    }
}

func TestFIv1UnprovenLiveJournalHeadFailsWithoutAnyCursorAdvancement(t *testing.T) {
    for _,tc:=range []struct{
        name string
        postHead,postFirst,postJournal string
        queryError error
        want error
    }{
        {name:"still behind",postHead:"170",want:usncapture.ErrConflict},
        {name:"identity changed",postHead:"200",postJournal:"21",want:usncapture.ErrConflict},
        {name:"retention overtook durable",postHead:"200",postFirst:"105",want:usncapture.ErrGap},
        {name:"fresh query unavailable",queryError:errors.New("journal read unavailable")},
    } {
        t.Run(tc.name,func(t *testing.T){
            store,source,journal:=nativeDeferredWindowsSource(t)
            journal.NextUSN="120"
            queries:=0
            query:=func(context.Context,string,string)(records.USNJournalState,error){
                queries++
                if queries==1{return journal,nil}
                if tc.queryError!=nil{return records.USNJournalState{},tc.queryError}
                post:=journal
                if tc.postHead!=""{post.NextUSN=tc.postHead}
                if tc.postFirst!=""{post.FirstUSN=tc.postFirst}
                if tc.postJournal!=""{post.JournalID=tc.postJournal}
                return post,nil
            }
            read:=func(_ context.Context,scope,root,start string)(records.USNReadBatch,error){
                return records.USNReadBatch{
                    ObservedAt:journal.ObservedAt,CollectionMethod:journal.CollectionMethod,
                    ScopeID:scope,VolumeIdentity:journal.VolumeIdentity,JournalID:journal.JournalID,
                    StartUSN:start,NextUSN:"180",
                    Records:[]records.USNChangeObservation{deferredWindowsChange("40","1","150")},
                },nil
            }
            advanced,err:=captureUSNDeferredOnceWithReaders(context.Background(),
                journal.ScopeID,`C:\`,store,source,query,read)
            if advanced||err==nil||queries!=2{
                t.Fatalf("unproven raw journal advanced or skipped confirmation: advanced=%t err=%v queries=%d",advanced,err,queries)
            }
            if tc.want!=nil&&!errors.Is(err,tc.want){
                t.Fatalf("expected %v, got %v",tc.want,err)
            }
            if store.CaptureCursor().NextUSN!="100"||
                store.ProcessingCursor().NextUSN!="100"||
                source.VolatileUSN()!="100"||source.DurableUSN()!="100"{
                t.Fatal("unverified NTFS source mutated FI's original cursors")
            }
            if _,found,e:=store.Next();e!=nil||found{
                t.Fatalf("failed source still persisted unverified original interval: %v",e)
            }
        })
    }
}
