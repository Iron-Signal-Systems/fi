// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
    "bufio"
    "context"
    "encoding/json"
    "errors"
    "fmt"
    "os"
    "path/filepath"
    "strings"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
    "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

// processCapturedUSNVolumeOnce runs a SINGLE bounded consumer pass over an
// already durable USN volume segment. It never accesses the live NTFS journal.
// No File-ID re-observation, content hashing or current-state path filtering
// is performed in this source-only lane.
//
// WIRING GATE: this is not yet selected by FICollector -service. Durable
// publication replay/retention and historical scope-index ownership must
// be verified before integrating with service startup.
func processCapturedUSNVolumeOnce(
    ctx context.Context,
    store *usncapture.Store,
    roots []usncapture.GovernedProcessingPlan,
    spoolDir string,
    collector spool.CollectorIdentity,
) (bool,error) {
    return processCapturedUSNVolumeOnceWithHistory(ctx,store,roots,spoolDir,collector,nil)
}

func processCapturedUSNVolumeOnceWithHistory(
    ctx context.Context,
    store *usncapture.Store,
    roots []usncapture.GovernedProcessingPlan,
    spoolDir string,
    collector spool.CollectorIdentity,
    history *usncapture.DirectoryHistoryIndex,
) (bool,error) {
    if ctx == nil || store == nil || spoolDir=="" {
        return false,errors.New("FI USN processing requires verified physical capture store and spool")
    }
    if err:=ctx.Err();err!=nil{return false,err}
    seg,ok,err:=store.Next()
    if errors.Is(err,usncapture.ErrAmbiguousPublication){
        pending,hasIntent,readErr:=store.PendingAmbiguousPublication()
        if readErr!=nil{return false,readErr}
        if !hasIntent{return false,err}
        if history!=nil{
            if err:=history.AddSegment(pending);err!=nil{return false,err}
        }
        expected,buildErr:=usncapture.BuildVolumeProjections(pending,roots)
        if buildErr!=nil{return false,buildErr}
        published,recoverErr:=findPublishedScopedUSNBatches(ctx,spoolDir,pending,expected)
        if recoverErr!=nil{return false,recoverErr}
        proof,proofErr:=usncapture.VerifyVolumeSourcePublication(pending,expected,published)
        if proofErr!=nil{
            return false,fmt.Errorf("%w: published source cannot be proven: %v",
                usncapture.ErrAmbiguousPublication,proofErr)
        }
        if err:=ctx.Err();err!=nil{return false,err}
        if err:=commitUSNProcessedRelease(store,pending,proof);err!=nil{return false,err}
        return true,nil
    }
    if err!=nil||!ok{return false,err}
    if history!=nil{
        if err:=history.AddSegment(seg);err!=nil{return false,err}
    }
    projections,err:=usncapture.BuildVolumeProjections(seg,roots)
    if err!=nil{return false,err}
    if err:=ctx.Err();err!=nil{return false,err}
    writer,err:=spool.NewWriter(spoolDir,spool.DefaultBatchSize,collector)
    if err!=nil{return false,err}
    // The writer has passed all preflight checks, but has published NOTHING
    // yet. Durably mark this exact source interval before its first spool
    // append, so restart cannot send it twice if publication succeeds but
    // the processed-cursor receipt is interrupted.
    if err:=store.BeginScopedPublication(seg);err!=nil{
        _ = writer.Abandon()
        return false,fmt.Errorf("begin fail-closed scoped USN publication: %w",err)
    }
    if err:=appendCapturedUSNInterval(ctx,writer,seg,projections);err!=nil{
        _=writer.Abandon()
        return false,err
    }
    if err:=writer.Close();err!=nil{return false,fmt.Errorf("finalize scoped USN custody: %w",err)}
    batches:=writer.FinalizedBatches()
    proof,err:=usncapture.VerifyVolumeSourcePublication(seg,projections,batches)
    if err!=nil{return false,fmt.Errorf("verify scoped source custody: %w",err)}
    if err:=ctx.Err();err!=nil{return false,err}
    if err:=commitUSNProcessedRelease(store,seg,proof);err!=nil{
        return false,fmt.Errorf("advance processed USN cursor only after verified spool: %w",err)
    }
    return true,nil
}

// findPublishedScopedUSNBatches is a COLD-START recovery path only. It does
// not read NTFS, re-create a sender batch or infer successful downstream
// custody. It proves the exact finalized FI spool source remains present.
// If the sender already moved the data, processing remains safely blocked
// pending durable transport/receiver-side reconciliation.
func findPublishedScopedUSNBatches(
    ctx context.Context, spoolDir string, original usncapture.Segment, expected []usncapture.ScopedProjection,
) ([]spool.FinalizedBatch,error) {
    if ctx==nil || spoolDir=="" {
        return nil,errors.New("FI source recovery requires original volume and spool")
    }
    return findPublishedUSNGroupBatches(ctx,spoolDir,[]usncapture.Segment{original})
}

type usnPublishedInterval struct{
 Scope,Journal,Start,Next string
}

func findPublishedUSNGroupBatches(ctx context.Context,spoolDir string,originals []usncapture.Segment)([]spool.FinalizedBatch,error){
    if ctx==nil||spoolDir==""||len(originals)==0{return nil,errors.New("FI source recovery requires exact original group")}
    want:=map[usnPublishedInterval]bool{}
    for _,original:=range originals{
        anchor,err:=usncapture.OriginalVolumeHeader(original)
        if err!=nil{return nil,err}
        want[usnPublishedInterval{anchor.CaptureScopeID,anchor.JournalID,anchor.StartUSN,anchor.NextUSN}]=true
    }
    entries,err:=os.ReadDir(spoolDir)
    if err!=nil{
        return nil,fmt.Errorf("%w: cannot inspect original FI spool: %v",
            usncapture.ErrAmbiguousPublication,err)
    }
    matches:=make([]spool.FinalizedBatch,0,1)
    for _,entry:=range entries {
        if err:=ctx.Err();err!=nil{return nil,err}
        if !strings.HasSuffix(entry.Name(),".manifest.json"){continue}
        if !entry.Type().IsRegular(){
            return nil,fmt.Errorf("%w: nonregular FI manifest %q",
                usncapture.ErrAmbiguousPublication,entry.Name())
        }
        manifestPath:=filepath.Join(spoolDir,entry.Name())
        verified,err:=spool.VerifyManifest(manifestPath)
        if err!=nil || !verified.Verified{
            return nil,fmt.Errorf("%w: invalid finalized spool %s: %v",
                usncapture.ErrAmbiguousPublication,entry.Name(),err)
        }
        file,err:=os.Open(verified.DataPath)
        if err!=nil{return nil,fmt.Errorf("%w: %v",usncapture.ErrAmbiguousPublication,err)}
        scan:=bufio.NewScanner(file)
        scan.Buffer(make([]byte,4096),spool.DefaultMaxBatchBytes)
        containsOriginal:=false
        for scan.Scan(){
            if err:=ctx.Err();err!=nil{_ =file.Close();return nil,err}
            var record spool.Record
            if err:=json.Unmarshal(scan.Bytes(),&record);err!=nil{
                _ =file.Close()
                return nil,fmt.Errorf("%w: malformed published record: %v",
                    usncapture.ErrAmbiguousPublication,err)
            }
            // A raw source interval may span several verified FI batches.
            // Cold recovery must collect its header, ALL source events and
            // governed projections, not just the final scoped projection.
            switch record.RecordKind {
            case "USNVolumeHeader","USNVolumeChange","USNCustodyExclusion","USNScopedCapture":
            default: continue
            }
            var v struct{
                CaptureScopeID string `json:"capture_scope_id"`
                JournalID string `json:"journal_id"`
                StartUSN string `json:"start_usn"`
                NextUSN string `json:"next_usn"`
            }
            if err:=json.Unmarshal(record.Payload,&v);err!=nil{
                _ =file.Close()
                return nil,fmt.Errorf("%w: malformed scoped record: %v",
                    usncapture.ErrAmbiguousPublication,err)
            }
            if want[usnPublishedInterval{v.CaptureScopeID,v.JournalID,v.StartUSN,v.NextUSN}] {
                // Do NOT filter by claimed SHA: the full independent verifier
                // must detect a changed digest, altered record or missing root.
                containsOriginal=true
            }
        }
        scanErr:=scan.Err()
        closeErr:=file.Close()
        if scanErr!=nil||closeErr!=nil {
            return nil,fmt.Errorf("%w: FI published scan failed: %v %v",
                usncapture.ErrAmbiguousPublication,scanErr,closeErr)
        }
        if containsOriginal {
            matches=append(matches,spool.FinalizedBatch{
                DataPath:verified.DataPath,ManifestPath:manifestPath,
                Manifest:verified.Manifest,
            })
        }
    }
    if len(matches)==0{
        return nil,fmt.Errorf("%w: original FI spool not locally provable; no replay authorized",
            usncapture.ErrAmbiguousPublication)
    }
    return matches,nil
}

// Release only after the processed cursor and exact membership receipt are
// durable; the raw capture worker never waits on this filesystem write.
func commitUSNProcessedRelease(store *usncapture.Store,seg usncapture.Segment,proof usncapture.ScopedPublicationProof)error{
    if !spool.CheckpointReleaseEnabled(){return store.CommitProcessed(seg,proof)}
    if err:=store.CommitProcessedForIndependentRelease(seg,proof);err!=nil{return err}
    if err:=spool.ConfiguredCheckpointRelease(proof.ReleaseMembers());err!=nil{
        return fmt.Errorf("%w: %v",usncapture.ErrReleasePending,err)
    }
    return nil
}

// The bounded path can prepare exact record payloads before the durable
// publication intent; the legacy path continues to use its spool writer.
type usnIntervalRecordWriter interface{Append(string,string,any)error; Abandon()error}
func appendCapturedUSNInterval(ctx context.Context,writer usnIntervalRecordWriter,seg usncapture.Segment,projections []usncapture.ScopedProjection)error{
    // The original retained source interval is always published first, even when
    // a File ID cannot be resolved into ANY governed-root ancestry. Do not
    // create one oversized batch payload: every USN_RECORD_V2 gets its own
    // bounded FI transport record with exact order/duplicate preservation.
    header,err:=usncapture.OriginalVolumeHeader(seg)
    if err!=nil{return err}
    if err:=writer.Append("USNVolumeHeader",seg.Batch.ScopeID,header);err!=nil{
        return fmt.Errorf("publish original volume USN interval: %w",err)
    }
    if seg.Exclusion!=nil{
        // The signed exclusion is source ATTESTATION, not backend-recreated
        // evidence. It is an ordered sibling of the v2 volume header and
        // must be present for local processed-cursor publication.
        if err:=writer.Append("USNCustodyExclusion",seg.Batch.ScopeID,*seg.Exclusion);err!=nil{
            return fmt.Errorf("publish signed NTFS custody exclusion: %w",err)
        }
    }
    for index:=range seg.Batch.Records{
        if err:=ctx.Err();err!=nil{return err}
        event:=usncapture.OriginalVolumeChangeAt(header,index,seg.Batch.Records[index])
        if err:=writer.Append("USNVolumeChange",seg.Batch.ScopeID,event);err!=nil{
            return fmt.Errorf("publish original USN event %d: %w",index,err)
        }
    }
    // No source cursor is touched until ALL original records and every
    // governed projection are independently verified in immutable FI custody.
    for _,p:=range projections{
        if err:=ctx.Err();err!=nil{
            return err
        }
        if err:=writer.Append("USNScopedCapture",p.GovernedScopeID,p);err!=nil{
            _ = writer.Abandon()
            return fmt.Errorf("append scoped USN source: %w",err)
        }
    }

    return nil
}

// Independent source processing keeps one writer open across a bounded
// captured interval group. Capture and history retain their original
// interval identities; only spool packing and cursor fsync frequency change.
func processCapturedUSNGroup(ctx context.Context,store *usncapture.Store,
 roots []usncapture.GovernedProcessingPlan,spoolDir string,
 collector spool.CollectorIdentity,history *usncapture.DirectoryHistoryIndex,pollEvery ...time.Duration)(bool,error){
 if ctx==nil||store==nil||spoolDir==""||!spool.CheckpointReleaseEnabled(){
  return false,errors.New("FI grouped source requires independent release-enabled custody")
 }
 if err:=ctx.Err();err!=nil{return false,err}
 // Process each newly durable suffix immediately, but retain its original
 // identities and projections until the bounded independent publication deadline.
 // Nothing is released or cursor-committed before the exact group proof.
 poll:=time.Second
 if len(pollEvery)>0{poll=pollEvery[0]}
 if poll<=0{return false,errors.New("FI source publication poll interval must be positive")}
 bounded:=spool.AccountedGroupPublicationEnabled()
 publicationEvery,groupMaxBytes,tuningErr:=usnPublicationSettings(ctx,bounded)
 if tuningErr!=nil{return false,tuningErr}
 var group usnPreparedGroup
 if bounded{
  limits,err:=spool.AccountedPublicationLimitsForSpool(spoolDir)
  if err!=nil{return false,err}
  group=usnPreparedGroup{limits:limits,payload:usnReservedRecords{maxBytes:groupMaxBytes,maxRecordBytes:limits.MaxRecordBytes}}
 }
 window:=new(usncapture.PublicationWindow)
 var segments []usncapture.Segment
 var intervals []usncapture.PublicationInterval
 var deadline time.Time
 var recovering bool
 var err error
 for {
  if err:=ctx.Err();err!=nil{return false,err}
  added,resume,full,pollErr:=window.Poll(store)
  if pollErr!=nil{return false,pollErr}
  if len(segments)==0&&len(added)==0{return false,nil}
  if deadline.IsZero(){deadline=time.Now().Add(publicationEvery)}
  recovering=resume
  // Directory link history is a real chronological dependency. Index
  // the durable suffix in source order before the independent read-only
  // projection workers. Later intervals cannot change ancestry as of an
  // earlier event USN: source intervals are disjoint and end-exclusive.
  workers:=1
  if history!=nil{
   for _,seg:=range added{
    if err:=ctx.Err();err!=nil{return false,err}
    if err:=history.AddSegment(seg);err!=nil{return false,err}
   }
   workers=4
  }
  var prepared []usncapture.PublicationInterval
  if admission:=usnAdmissionFromContext(ctx);admission!=nil&&history!=nil{
   prepared,err=usncapture.BuildAdaptivePublicationIntervals(ctx,added,roots,admission.controller,admission.sample)
  }else{
   prepared,err=usncapture.BuildPublicationIntervals(ctx,added,roots,workers)
  }
  if err!=nil{return false,err}
  if bounded&&!recovering{
   for _,interval:=range prepared{
    accepted,ready,err:=group.admit(func(records *usnReservedRecords)error{
     return appendCapturedUSNInterval(ctx,records,interval.Segment,interval.Projections)
    })
    if err!=nil{return false,err}
    if accepted{
     segments=append(segments,interval.Segment)
     intervals=append(intervals,interval)
    }
    if ready{full=true;break}
   }
  }else{
   segments=append(segments,added...)
   intervals=append(intervals,prepared...)
  }
  if recovering||full||!time.Now().Before(deadline){break}
  delay:=poll
  if remaining:=time.Until(deadline);remaining<delay{delay=remaining}
  timer:=time.NewTimer(delay)
  select{
  case <-ctx.Done():timer.Stop();return false,ctx.Err()
  case <-timer.C:
  }
 }
 var batches []spool.FinalizedBatch
 if recovering{
  // A durable group intent exists. No fresh writer is authorized; prove
  // the entire exact group from retained unreleased finalized spool.
  batches,err=findPublishedUSNGroupBatches(ctx,spoolDir,segments)
  if err!=nil{return false,err}
 }else if bounded{
  // Each prepared interval has one exact serialized prefix boundary.
  // Capacity retries select a smaller prefix without re-encoding payloads.
  // A durable intent still freezes the complete original membership.
  for {
   attempted:=false
   batches,attempted,err=spool.PublishReservedGroupForSpool(ctx,spoolDir,collector,group.prefix(len(intervals)),func()error{return store.BeginPublicationGroup(segments)},groupMaxBytes)
   if err==nil{break}
   if attempted||len(intervals)==1||(!ficustody.IsCapacityDenial(err)&&!errors.Is(err,spool.ErrReservedGroupTooLarge)){return false,err}
   n:=(len(intervals)+1)/2
   intervals=intervals[:n];segments=segments[:n]
  }
 }else{
  writer,err:=spool.NewWriter(spoolDir,spool.DefaultBatchSize,collector)
  if err!=nil{return false,err}
  if err:=store.BeginPublicationGroup(segments);err!=nil{_ =writer.Abandon();return false,err}
  for _,interval:=range intervals{
   if err:=appendCapturedUSNInterval(ctx,writer,interval.Segment,interval.Projections);err!=nil{
    _=writer.Abandon();return false,err
   }
  }
  if err:=writer.Close();err!=nil{return false,err}
  batches=writer.FinalizedBatches()
 }
 proof,err:=usncapture.VerifyVolumePublicationGroup(ctx,intervals,batches)
 if err!=nil{return false,fmt.Errorf("%w: grouped publication cannot be proven: %v",usncapture.ErrAmbiguousPublication,err)}
 if err:=ctx.Err();err!=nil{return false,err}
 if err:=store.CommitPublicationGroup(proof);err!=nil{return false,err}
 if err:=spool.CheckpointReleaseForSpool(spoolDir,proof.ReleaseMembers());err!=nil{
  return false,fmt.Errorf("%w: %v",usncapture.ErrReleasePending,err)
 }
 return true,nil
}
