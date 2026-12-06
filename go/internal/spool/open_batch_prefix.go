// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package spool

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// OpenBatchPrefix describes the exact synced private evidence prefix.
// It is not a manifest, release, sender claim or source checkpoint.
// The owning producer must bind it to its durable source progress.
type OpenBatchPrefix struct {
	BatchID string `json:"batch_id"`
	CreatedAt string `json:"created_at"`
	Collector CollectorIdentity `json:"collector"`
	Records int `json:"records"`
	Bytes int64 `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// SyncOpenPrefix drains buffered data and syncs it without publishing,
// closing the writer, changing its identity or settling its reservation.
// A source owner may use the returned witness in its checkpoint protocol
// only when it also implements exact startup recovery of that witness.
func (w *Writer) SyncOpenPrefix() (OpenBatchPrefix, bool, error) {
	var zero OpenBatchPrefix
	if w==nil || w.closed { return zero,false,ErrWriterClosed }
	if w.capacityFailed { return zero,false,ErrBatchCapacityAuthority }
	if w.pending!=nil { return zero,false,ErrWriterPendingFinalization }
	if w.file==nil {
		if w.count!=0 || w.dataBytes!=0 { return zero,false,errors.New("FI missing open batch") }
		return zero,false,nil
	}
	if w.count==0 { return zero,false,nil }
	if w.buffer==nil || w.dataHasher==nil { return zero,false,errors.New("FI missing open batch state") }
	if err:=w.buffer.Flush();err!=nil{return zero,false,err}
	if err:=w.file.Sync();err!=nil{return zero,false,err}
	info,err:=w.file.Stat()
	if err!=nil{return zero,false,err}
	if !info.Mode().IsRegular()||info.Size()!=w.dataBytes{return zero,false,ErrBatchSizeMismatch}
	return OpenBatchPrefix{
		BatchID:w.batchID,CreatedAt:w.createdAt,Collector:w.collector,
		Records:w.count,Bytes:w.dataBytes,SHA256:hex.EncodeToString(w.dataHasher.Sum(nil)),
	},true,nil
}

func validOpenBatchID(id string) bool {
	i:=strings.LastIndexByte(id,'-')
	if i<0||len(id)-i-1!=16{return false}
	at,err:=time.Parse("20060102T150405.000000000Z",id[:i])
	if err!=nil||at.Format("20060102T150405.000000000Z")!=id[:i]{return false}
	suffix:=id[i+1:]
	_,err=hex.DecodeString(suffix)
	return err==nil&&suffix==strings.ToLower(suffix)
}

type prefixLineCounter struct{ n int64; last byte }
func (c *prefixLineCounter) Write(p []byte)(int,error){
	if len(p)!=0{c.last=p[len(p)-1]}
	c.n+=int64(bytes.Count(p,[]byte{'\n'}))
	return len(p),nil
}

// VerifyOpenPrefix checks a private open artifact against a previously
// persisted prefix witness. It permits an uncommitted suffix, but does
// not truncate, adopt or publish it. Invoke only under exclusive producer
// recovery ownership. Missing or altered committed bytes fail closed.
func VerifyOpenPrefix(workDir string,p OpenBatchPrefix)(suffixBytes int64,err error){
	if !filepath.IsAbs(workDir){return 0,errors.New("FI open batch directory must be absolute")}
	if err:=p.Validate();err!=nil{return 0,err}
	return verifyPrefixFile(filepath.Join(workDir,"batch-"+p.BatchID+".open"),p)
}

// Validate checks the persisted witness shape without reading its evidence.
func (p OpenBatchPrefix) Validate() error {
	if !validOpenBatchID(p.BatchID)||p.Records<=0||
		p.Bytes<=0||int64(p.Records)>p.Bytes||!validSHA256(p.SHA256)||
		p.Collector.ExecutablePath==""||!validSHA256(p.Collector.ExecutableSHA256){
		return errors.New("FI invalid open batch prefix witness")
	}
	at,err:=time.Parse(time.RFC3339Nano,p.CreatedAt)
	if err!=nil||at.IsZero()||at.UTC().Format("2006-01-02T15:04:05.000000000Z")!=p.CreatedAt{
		return errors.New("FI invalid open batch creation time")
	}
	return nil
}

func verifyPrefixFile(path string,p OpenBatchPrefix)(int64,error){
	before,err:=os.Lstat(path)
	if err!=nil{return 0,err}
	if !before.Mode().IsRegular()||before.Size()<p.Bytes{return 0,ErrBatchSizeMismatch}
	f,err:=os.Open(path)
	if err!=nil{return 0,err}
	defer f.Close()
	opened,err:=f.Stat()
	if err!=nil{return 0,err}
	if !os.SameFile(before,opened)||opened.Size()!=before.Size(){return 0,errors.New("FI open batch changed")}
	h:=sha256.New()
	lines:=&prefixLineCounter{}
	if _,err:=io.CopyN(io.MultiWriter(h,lines),f,p.Bytes);err!=nil{return 0,err}
	if hex.EncodeToString(h.Sum(nil))!=p.SHA256{return 0,ErrBatchHashMismatch}
	if lines.n!=int64(p.Records)||lines.last!='\n'{return 0,ErrBatchCountMismatch}
	after,err:=f.Stat()
	if err!=nil{return 0,err}
	if after.Size()!=opened.Size()||!after.ModTime().Equal(opened.ModTime()){
		return 0,errors.New("FI open batch changed during verification")
	}
	return opened.Size()-p.Bytes,nil
}


// VerifyPreparedPrefix recognizes the same witness after the open file has
// been renamed to a private prepared data artifact. It grants no release.
func VerifyPreparedPrefix(workDir string,p OpenBatchPrefix)(int64,error){
	if !filepath.IsAbs(workDir){return 0,errors.New("FI prepared directory must be absolute")}
	if err:=p.Validate();err!=nil{return 0,err}
	return verifyPrefixFile(filepath.Join(workDir,"batch-"+p.BatchID+".jsonl"),p)
}

// VerifyFinalizedPrefix is a recovery-only proof for an EXACT sealed prefix.
// A batch containing additional, uncheckpointed records cannot discharge
// the witness. Its source owner must resolve that interrupted transaction.
func VerifyFinalizedPrefix(dir string,p OpenBatchPrefix)(FinalizedBatch,error){
	var zero FinalizedBatch
	if !filepath.IsAbs(dir){return zero,errors.New("FI finalized directory must be absolute")}
	if err:=p.Validate();err!=nil{return zero,err}
	path:=filepath.Join(dir,"batch-"+p.BatchID+".manifest.json")
	info,err:=os.Lstat(path)
	if err!=nil{return zero,err}
	if !info.Mode().IsRegular()||info.Size()<=0||info.Size()>maxAccountedManifestBytes{return zero,errors.New("FI invalid finalized prefix manifest")}
	f,err:=os.Open(path)
	if err!=nil{return zero,err}
	defer f.Close()
	opened,err:=f.Stat()
	if err!=nil{return zero,err}
	if !os.SameFile(info,opened)||opened.Size()!=info.Size(){return zero,errors.New("FI finalized manifest changed")}
	raw,err:=io.ReadAll(io.LimitReader(f,maxAccountedManifestBytes+1))
	if err!=nil{return zero,err}
	if int64(len(raw))!=info.Size(){return zero,ErrBatchSizeMismatch}
	m,err:=DecodeManifest(bytes.NewReader(raw))
	if err!=nil{return zero,err}
	if m.BatchID!=p.BatchID||m.Collector!=p.Collector||m.CreatedAt!=p.CreatedAt||
		m.RecordCount!=p.Records||m.DataBytes!=p.Bytes||m.DataSHA256!=p.SHA256{
		return zero,errors.New("FI finalized batch differs from committed open prefix")
	}
	data:=filepath.Join(dir,m.DataFile)
	n,err:=verifyPrefixFile(data,p)
	if err!=nil{return zero,err}
	if n!=0{return zero,ErrBatchSizeMismatch}
	sum:=sha256.Sum256(raw)
	return FinalizedBatch{DataPath:data,ManifestPath:path,Manifest:m,ManifestSHA256:hex.EncodeToString(sum[:])},nil
}
