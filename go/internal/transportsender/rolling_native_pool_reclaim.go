// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// inspectAcknowledgedNativePool verifies the complete detached native ACK
// independently of the pool payload. Missing pool members are allowed only
// after that proof succeeds, so an interrupted cleanup can be reconciled.
// The caller must hold the admitted lane and pool exclusively throughout
// inspection, deletion and native storage-accounting measurement.
func inspectAcknowledgedNativePool(ctx context.Context, lane IndependentPoolLane, pool, sourceID, id string) (RollingRetirementProof, []string, error) {
	var zero RollingRetirementProof
	if ctx == nil {
		return zero, nil, errors.New("FI native pool reclamation context required")
	}
	if err := ctx.Err(); err != nil {
		return zero, nil, err
	}
	w := IndependentPoolWork{ClaimRoot: lane.ClaimRoot, GenerationID: id}
	dir, c, inv, idx, err := loadClosedNativeHandoff(lane, pool, sourceID, w, 512<<20, 1<<20, 75<<30, 1<<30)
	if err != nil {
		return zero, nil, err
	}
	if _, err := readRollingReceipt(dir, inv.ClaimSHA256, inv.Signed); err != nil {
		return zero, nil, err
	}
	active := independentClaimDir(lane.ClaimRoot)
	if info, err := os.Lstat(active); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return zero, nil, errors.New("FI native pool reclamation active claim not real")
		}
		current, err := loadIndependentClaimIntent(active)
		if err != nil {
			return zero, nil, err
		}
		if current.GenerationID == id {
			return zero, nil, errors.New("FI native pool reclamation duplicate active claim")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return zero, nil, err
	}
	for _, a := range poolClaimArtifacts(c) {
		if err := ctx.Err(); err != nil {
			return zero, nil, err
		}
		if _, err := os.Lstat(filepath.Join(lane.Spool, a.name)); !errors.Is(err, os.ErrNotExist) {
			return zero, nil, errors.New("FI native pool reclamation original still visible")
		}
	}
	proof := RollingRetirementProof{GenerationID: id, ClaimSHA256: idx.ClaimSHA256, InventorySHA256: idx.InventorySHA256, Retired: true}
	frameDir := filepath.Join(pool, nativeFramePoolPrefix+id)
	info, err := os.Lstat(frameDir)
	if errors.Is(err, os.ErrNotExist) {
		return proof, nil, nil
	}
	if err != nil {
		return zero, nil, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return zero, nil, errors.New("FI native pool reclamation directory not real")
	}
	entries, err := os.ReadDir(frameDir)
	if err != nil {
		return zero, nil, err
	}
	expected := make(map[string]nativeFrameExtent, len(idx.Frames))
	for i, extent := range idx.Frames {
		expected[nativeFrameName(i)] = extent
	}
	names := make([]string, 0, len(entries))
	hasIndex := false
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return zero, nil, err
		}
		name := entry.Name()
		if !entry.Type().IsRegular() {
			return zero, nil, errors.New("FI native pool reclamation nonregular artifact")
		}
		if name == nativeFramePoolReceipt {
			actual, err := readNativeFramePoolIndex(frameDir, c, inv, 1<<30)
			if err != nil || !sameNativeFrameIndex(actual, idx) {
				return zero, nil, errors.Join(err, errors.New("FI native pool reclamation index differs"))
			}
			hasIndex = true
			continue
		}
		extent, ok := expected[name]
		if !ok {
			return zero, nil, errors.New("FI native pool reclamation unknown artifact")
		}
		f, err := openIndependentSnapshotFile(filepath.Join(frameDir, name))
		if err != nil {
			return zero, nil, err
		}
		h := sha256.New()
		n, readErr := io.Copy(h, io.LimitReader(&rollingContextReader{ctx: ctx, ReadCloser: f}, int64(extent.Bytes)+1))
		if err := errors.Join(readErr, f.Close()); err != nil {
			return zero, nil, err
		}
		if uint64(n) != extent.Bytes || hex.EncodeToString(h.Sum(nil)) != extent.SHA256 {
			return zero, nil, errors.New("FI native pool reclamation frame differs")
		}
		names = append(names, name)
	}
	if hasIndex {
		names = append(names, nativeFramePoolReceipt)
	}
	return proof, names, nil
}

// InspectAcknowledgedNativePoolReclamation supplies an exact native ACK
// witness; it does not credit capacity or mutate any custody.
func InspectAcknowledgedNativePoolReclamation(ctx context.Context, lane IndependentPoolLane, pool, sourceID, id string) (RollingRetirementProof, error) {
	proof, _, err := inspectAcknowledgedNativePool(ctx, lane, pool, sourceID, id)
	return proof, err
}

// ReclaimAcknowledgedNativePool is authority-only and removes only the
// validated private frame set. The closed working receipts are retained.
// No recursive deletion or inferred accounting credit is permitted.
func ReclaimAcknowledgedNativePool(ctx context.Context, lane IndependentPoolLane, pool, sourceID, id string) error {
	_, names, err := inspectAcknowledgedNativePool(ctx, lane, pool, sourceID, id)
	if err != nil {
		return err
	}
	dir := filepath.Join(pool, nativeFramePoolPrefix+id)
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// NativeClosedAcknowledgementPresent distinguishes a valid offline handoff
// from a complete durable ACK. Only an absent receipt is offline; malformed
// or inaccessible receipts fail closed. This does not authorize deletion.
func NativeClosedAcknowledgementPresent(ctx context.Context,lane IndependentPoolLane,pool,sourceID,id string)(bool,error){
 if ctx==nil{return false,errors.New("FI native acknowledgement context required")}
 if err:=ctx.Err();err!=nil{return false,err}
 dir,_,inv,_,err:=loadClosedNativeHandoff(lane,pool,sourceID,IndependentPoolWork{ClaimRoot:lane.ClaimRoot,GenerationID:id},512<<20,1<<20,75<<30,1<<30)
 if err!=nil{return false,err}
 info,err:=os.Lstat(filepath.Join(dir,rollingDeliveryName))
 if errors.Is(err,os.ErrNotExist){return false,nil}
 if err!=nil{return false,err}
 if !info.Mode().IsRegular(){return false,errors.New("FI native acknowledgement not regular")}
 if _,err:=readRollingReceipt(dir,inv.ClaimSHA256,inv.Signed);err!=nil{return false,err}
 return true,nil
}
