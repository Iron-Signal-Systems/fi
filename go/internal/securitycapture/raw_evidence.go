// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package securitycapture

import(
 "bytes"
 "encoding/base64"
 "encoding/json"
 "errors"
 "fmt"
)

// RawEvidenceChunk carries exact canonical capture segment bytes, including
// source-matching events not selected for governed file-activity projection.
// Chunking is deterministic and independent of transport batch boundaries.
// It does not manufacture a governed scope or assert an audit outcome.
// The receiver must conserve and independently verify the complete sequence
// before a compressed custody proof can authorize raw working-file cleanup.
const RawEvidenceVersion="fi-security-raw-evidence/1"
const RawEvidenceChunkBytes=128<<10
const MaxRawEvidenceChunks=MaxSegmentBytes/RawEvidenceChunkBytes

type RawEvidenceChunk struct{
 Version string `json:"version"`
 SourceID string `json:"source_id"`
 AnchorSHA256 string `json:"anchor_sha256"`
 Sequence uint64 `json:"sequence"`
 PreviousSHA256 string `json:"previous_sha256"`
 SegmentSHA256 string `json:"segment_sha256"`
 EncodedSHA256 string `json:"encoded_sha256"`
 EncodedBytes uint64 `json:"encoded_bytes"`
 Index int `json:"index"`
 Count int `json:"count"`
 DataBase64 string `json:"data_base64"`
}

func ValidateRawEvidenceChunk(c RawEvidenceChunk)error{
 if c.Version!=RawEvidenceVersion||c.SourceID==""||len(c.SourceID)>1024||
  c.Sequence==0||!retentionSHAValid(c.AnchorSHA256)||!retentionSHAValid(c.PreviousSHA256)||
  !retentionSHAValid(c.SegmentSHA256)||!retentionSHAValid(c.EncodedSHA256)||
  c.EncodedBytes==0||c.EncodedBytes>MaxSegmentBytes||
  c.Count<1||c.Count>MaxRawEvidenceChunks||c.Index<0||c.Index>=c.Count||
  uint64(c.Count)!=(c.EncodedBytes+RawEvidenceChunkBytes-1)/RawEvidenceChunkBytes||
  len(c.DataBase64)>base64.StdEncoding.EncodedLen(RawEvidenceChunkBytes){return ErrCorrupt}
 raw,err:=base64.StdEncoding.Strict().DecodeString(c.DataBase64)
 if err!=nil||base64.StdEncoding.EncodeToString(raw)!=c.DataBase64{return ErrCorrupt}
 expected:=uint64(RawEvidenceChunkBytes)
 if c.Index==c.Count-1{expected=c.EncodedBytes-uint64(c.Index)*RawEvidenceChunkBytes}
 if uint64(len(raw))!=expected{return ErrCorrupt}
 return nil
}

// BuildRawEvidence verifies the source transition before exposing raw
// transport chunks. Canonical serialization is the same as capture Append;
// no re-parsing or normalizing the original event XML is performed.
func BuildRawEvidence(anchor Anchor,initial,before Cursor,seg Segment)([]RawEvidenceChunk,Cursor,error){
 if err:=validateAnchor(anchor);err!=nil{return nil,Cursor{},err}
 anchorRaw,err:=json.Marshal(anchor)
 if err!=nil{return nil,Cursor{},err}
 want:=Cursor{BookmarkXML:anchor.BookmarkXML,SHA256:digest(anchorRaw),Bytes:uint64(len(anchorRaw))}
 if anchor.BookmarkXML!=""{want.RecordID,err=bookmarkID(anchor.BookmarkXML);if err!=nil{return nil,Cursor{},err}}
 if initial!=want||!validRetentionCursor(before)||before.Sequence<initial.Sequence||
  before.Bytes<initial.Bytes||before.Records<initial.Records||before.RecordID<initial.RecordID||
  (before.Sequence==initial.Sequence&&before!=initial){return nil,Cursor{},ErrCorrupt}
 raw,err:=json.Marshal(seg)
 if err!=nil||len(raw)==0||len(raw)>MaxSegmentBytes{return nil,Cursor{},errors.Join(err,ErrCapacity)}
 next,err:=advance(before,seg,uint64(len(raw)))
 if err!=nil{return nil,Cursor{},err}
 count:=(len(raw)+RawEvidenceChunkBytes-1)/RawEvidenceChunkBytes
 fullDigest:=digest(raw)
 out:=make([]RawEvidenceChunk,0,count)
 for i:=0;i<count;i++{
  start:=i*RawEvidenceChunkBytes
  end:=start+RawEvidenceChunkBytes
  if end>len(raw){end=len(raw)}
  c:=RawEvidenceChunk{Version:RawEvidenceVersion,SourceID:anchor.SourceID,AnchorSHA256:initial.SHA256,
   Sequence:seg.Sequence,PreviousSHA256:seg.PreviousSHA256,SegmentSHA256:seg.SHA256,
   EncodedSHA256:fullDigest,EncodedBytes:uint64(len(raw)),Index:i,Count:count,
   DataBase64:base64.StdEncoding.EncodeToString(raw[start:end])}
  if err:=ValidateRawEvidenceChunk(c);err!=nil{return nil,Cursor{},err}
  out=append(out,c)
 }
 return out,next,nil
}

// VerifyRawEvidence reconstructs only one bounded original segment. Every
// chunk must be present exactly once and in order, with a common source,
// anchor and segment identity. A chunk count or a selected-record count
// alone is never a conservation proof.
func VerifyRawEvidence(anchor Anchor,initial,before Cursor,chunks []RawEvidenceChunk)(Segment,Cursor,error){
 var zero Segment
 if len(chunks)==0||len(chunks)>MaxRawEvidenceChunks{return zero,Cursor{},ErrCorrupt}
 first:=chunks[0]
 if err:=ValidateRawEvidenceChunk(first);err!=nil{return zero,Cursor{},err}
 if first.SourceID!=anchor.SourceID||first.AnchorSHA256!=initial.SHA256||first.PreviousSHA256!=before.SHA256||
  first.Count!=len(chunks){return zero,Cursor{},ErrCorrupt}
 var raw bytes.Buffer
 raw.Grow(int(first.EncodedBytes))
 for i,c:=range chunks{
  if err:=ValidateRawEvidenceChunk(c);err!=nil{return zero,Cursor{},err}
  if c.Index!=i||c.Count!=first.Count||c.SourceID!=first.SourceID||c.AnchorSHA256!=first.AnchorSHA256||
   c.Sequence!=first.Sequence||c.PreviousSHA256!=first.PreviousSHA256||c.SegmentSHA256!=first.SegmentSHA256||
   c.EncodedSHA256!=first.EncodedSHA256||c.EncodedBytes!=first.EncodedBytes{return zero,Cursor{},ErrCorrupt}
  decoded,err:=base64.StdEncoding.Strict().DecodeString(c.DataBase64)
  if err!=nil{return zero,Cursor{},err}
  raw.Write(decoded)
 }
 if uint64(raw.Len())!=first.EncodedBytes||digest(raw.Bytes())!=first.EncodedSHA256{return zero,Cursor{},ErrCorrupt}
 var seg Segment
 if err:=strictJSON(raw.Bytes(),&seg);err!=nil{return zero,Cursor{},err}
 if seg.Sequence!=first.Sequence||seg.PreviousSHA256!=first.PreviousSHA256||seg.SHA256!=first.SegmentSHA256{return zero,Cursor{},ErrCorrupt}
 canonical,err:=json.Marshal(seg)
 if err!=nil||!bytes.Equal(canonical,raw.Bytes()){return zero,Cursor{},errors.Join(err,ErrCorrupt)}
 // Reuse the exact source-anchor validation, including canonical bytes
 // and native bookmark progression, rather than a second cursor contract.
 _,next,err:=BuildRawEvidence(anchor,initial,before,seg)
 if err!=nil{return zero,Cursor{},fmt.Errorf("raw Security evidence transition: %w",err)}
 return seg,next,nil
}


// RawEvidence returns the canonical raw transport payload for a previously
// read immutable segment. Anchor identity is fixed for the Store lifetime.
func(s *Store) RawEvidence(before Cursor,seg Segment)([]RawEvidenceChunk,Cursor,error){
 if s==nil{return nil,Cursor{},ErrCorrupt}
 return BuildRawEvidence(s.anchor,s.initial,before,seg)
}
