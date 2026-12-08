// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

// NextIndependentClaim resumes the one durable claim before considering new
// work. A finalized but unreleased manifest is invisible to the sender.
// Selection uses the existing conservative generation envelope budget and
// never splits a published batch. The caller must own the admitted lane.
// No producer publication lock is held during discovery or manifest hashing.
func NextIndependentClaim(ctx context.Context, source, root, sourceID string, limit uint64) (IndependentClaim, bool, error) {
 return nextIndependentClaim(ctx,source,root,sourceID,limit,nil)
}

// snapshotIndependentRollover admits only the released membership visible
// at this rollover. Subsequent releases wait for the next interval.
func snapshotIndependentRollover(source string)(map[string]bool,error){
 return snapshotIndependentRolloverContext(context.Background(),source)
}

func snapshotIndependentRolloverContext(ctx context.Context,source string)(map[string]bool,error){
 return snapshotIndependentRolloverFrom(ctx,source,source)
}

// A spillover route must be supplied by the native admitted lane, never
// by an untrusted batch or a directory discovered beside its payload.
func snapshotIndependentRolloverFrom(ctx context.Context,source,releaseSource string)(map[string]bool,error){
 if ctx==nil||!filepath.IsAbs(source)||!filepath.IsAbs(releaseSource){return nil,errors.New("FI rollover requires admitted absolute spool routes")}
 if err:=ctx.Err();err!=nil{return nil,err}
 released,err:=readIndependentRolloverReleases(ctx,releaseSource)
 if err!=nil{return nil,err}
 paths,err:=scanPublishedBatchManifests(source)
 if err!=nil{return nil,err}
 ids:=map[string]bool{}
 for _,path:=range paths{
  if err:=ctx.Err();err!=nil{return nil,err}
  id:=strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(filepath.Base(path),publishedBatchPrefix),publishedBatchManifestSuffix))
  if _,ok:=released[id];ok{ids[id]=true}
 }
 return ids,nil
}

func nextIndependentClaim(ctx context.Context, source, root, sourceID string, limit uint64, eligible map[string]bool) (IndependentClaim, bool, error) {
 return nextIndependentClaimAccounted(ctx,source,root,sourceID,limit,eligible,nil)
}
func nextIndependentClaimAccounted(ctx context.Context,source,root,sourceID string,limit uint64,eligible map[string]bool,a *IndependentWorkingAccounting)(IndependentClaim,bool,error){
 return nextIndependentClaimFrom(ctx,source,root,source,sourceID,limit,eligible,a)
}

func nextIndependentClaimFrom(ctx context.Context,source,root,releaseSource,sourceID string,limit uint64,eligible map[string]bool,a *IndependentWorkingAccounting)(IndependentClaim,bool,error){
	if ctx == nil || sourceID == "" || !filepath.IsAbs(releaseSource) {
		return IndependentClaim{}, false, errors.New("FI independent queue requires context and source")
	}
	if err := ctx.Err(); err != nil {
		return IndependentClaim{}, false, err
	}
	if err := verifyIndependentClaimRoots(source, root); err != nil {
		return IndependentClaim{}, false, err
	}
	budget, err := generationPartitionBudget(limit)
	if err != nil {
		return IndependentClaim{}, false, err
	}
	if _, err := os.Lstat(independentClaimDir(root)); err == nil {
		c, err := BeginIndependentClaim(ctx, source, root, sourceID, nil, budget)
		return c, err == nil, err
	} else if !errors.Is(err, os.ErrNotExist) {
		return IndependentClaim{}, false, err
	}
	released, err := readIndependentRolloverReleases(ctx,releaseSource)
	if err != nil {
		return IndependentClaim{}, false, err
	}
	paths, err := scanPublishedBatchManifests(source)
	if err != nil {
		return IndependentClaim{}, false, err
	}
	var selected []string
	var used uint64
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return IndependentClaim{}, false, err
		}
		id := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(path), publishedBatchPrefix), publishedBatchManifestSuffix)
        if eligible!=nil&&!eligible[strings.ToLower(id)]{continue}
		proof, ok := released[strings.ToLower(id)]
		if !ok {
			continue
		}
		m, err := readIndependentClaimMember(path)
		if err != nil {
			return IndependentClaim{}, false, err
		}
		if proof != (spool.ReleasedBatch{BatchID: m.BatchID, ManifestSHA256: m.ManifestSHA256, DataSHA256: m.DataSHA256, RecordCount: m.RecordCount}) {
			return IndependentClaim{}, false, fmt.Errorf("FI released manifest %q differs from checkpoint proof", path)
		}
		var pairBytes uint64
		for _, name := range []string{filepath.Base(path), "batch-" + m.BatchID + ".jsonl"} {
			info, err := os.Lstat(filepath.Join(source, name))
			if err != nil {
				return IndependentClaim{}, false, err
			}
			if !info.Mode().IsRegular() || info.Size() <= 0 || (strings.HasSuffix(name, ".jsonl") && info.Size() != m.DataBytes) {
				return IndependentClaim{}, false, fmt.Errorf("FI released artifact %q differs from declared structure", name)
			}
			bound, err := partitionArtifactBound(name, uint64(info.Size()))
			if err != nil {
				return IndependentClaim{}, false, err
			}
			if bound > budget-pairBytes {
				return IndependentClaim{}, false, fmt.Errorf("FI indivisible released batch %q exceeds generation budget", id)
			}
			pairBytes += bound
		}
		if pairBytes > budget-used {
			break
		}
		selected = append(selected, path)
		used += pairBytes
		if len(selected) == independentClaimMaxMembers {
			break
		}
	}
	if len(selected) == 0 {
		return IndependentClaim{}, false, nil
	}
	c, err := beginIndependentClaimFrom(ctx, source, root, releaseSource, sourceID, selected, budget,a)
	return c, err == nil, err
}

// ResumeAcknowledgedIndependentClaim finishes a durable acknowledged claim
// without reopening the receiver or requiring a new signing identity. A
// malformed receipt fails closed. An absent receipt leaves the claim active.
func ResumeAcknowledgedIndependentClaim(ctx context.Context, source, root, sourceID string) (bool, error) {
	if ctx == nil || sourceID == "" {
		return false, errors.New("FI independent recovery requires context and source")
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := verifyIndependentClaimRoots(source, root); err != nil {
		return false, err
	}
	dir := independentClaimDir(root)
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	c, err := loadIndependentClaimIntent(dir)
	if err != nil {
		return false, err
	}
	if c.SourceID != sourceID {
		return false, errors.New("FI independent recovery source identity conflict")
	}
	if err := verifyIndependentClaimSource(c, source); err != nil {
		return false, err
	}
	if _, err := os.Lstat(filepath.Join(dir, "acknowledgement.json")); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	_, err = CompleteIndependentClaim(ctx, source, root, sourceID)
	return err == nil, err
}

// The authority may retire completed release files using the same short
// namespace guard. No sender can open a release during exact unlink.
func readIndependentRolloverReleases(ctx context.Context,source string)(map[string]spool.ReleasedBatch,error){
 guard,err:=spool.AcquirePublishBoundaryContext(ctx,source)
 if err!=nil{return nil,err}
 released,err:=spool.ReadCheckpointReleases(filepath.Join(filepath.Dir(source),"release"))
 return released,errors.Join(err,guard.Close())
}
