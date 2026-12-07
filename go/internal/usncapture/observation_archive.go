// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import (
 "bytes"
 "compress/gzip"
 "context"
 "encoding/json"
 "errors"
 "io"
 "path/filepath"
 "reflect"
 "strconv"
)

// Observation archive is an exact, local replay object. It is not a new
// source record, receiver ACK, accounting credit or deletion authority.
// Its trusted witness must be persisted by the custody authority before
// the original working objects can ever be removed.
const observationArchiveVersion = "fi-usn-observation-archive/1"
const maxObservationArchiveHistoryBytes = MaxPublicationGroupBytes
// JSON byte slices are base64; leave explicit room for metadata and framing.
const maxObservationArchiveDecodedBytes = 2*(MaxPublicationGroupBytes+maxObservationArchiveHistoryBytes+maxGroupCheckpointBytes)
const maxObservationArchiveEncodedBytes = maxObservationArchiveDecodedBytes

type ObservationArchiveWitness struct {
 Version string
 Before, After Cursor
 SourceReceiptSHA256 string
 SHA256 string
 Bytes uint64
}
type observationArchiveHeader struct {
 Version string
 Before, After Cursor
 Receipt groupReceipt
}
type observationArchiveEntry struct {
 Envelope, History []byte
}
// ArchivedObservationGroup retains the exact validated replay input.
// History bytes are private so only the original history verifier can apply
// them. Receiving this object grants no authority to delete any source.
type ArchivedObservationGroup struct {
 Segments []Segment
 history []directorySegmentHistory
}

func archiveHistoryValid(anchor Cursor,seg Segment,h directorySegmentHistory)bool{
 return historyMatchesAnchor(anchor,h)&&h.StartUSN==seg.Batch.StartUSN&&
 h.NextUSN==seg.Batch.NextUSN&&h.SourceBatchSHA256==seg.SHA256
}

// PrepareObservationArchive reads a committed source group without reading
// the observation cursor or requiring observation publication. The caller
// must hold native cleanup exclusion while preparing/committing the archive.
// It does not write or delete files. The authority must independently verify
// the returned bytes and bind their witness to actual durable pool custody.
func PrepareObservationArchive(ctx context.Context,dir string,before Cursor)([]byte,ObservationArchiveWitness,bool,error){
 var zero ObservationArchiveWitness
 if ctx==nil{return nil,zero,false,ErrConflict}
 if err:=ctx.Err();err!=nil{return nil,zero,false,err}
 group,err:=ReadCommittedObservationGroup(dir,before)
 if err!=nil||len(group)==0{return nil,zero,false,err}
 var receipt groupReceipt
 if err:=readGroupJSON(groupReceiptPath(dir,before.NextUSN),&receipt);err!=nil{return nil,zero,false,err}
 if err:=validateGroupReceipt(receipt,before);err!=nil{return nil,zero,false,err}
 if !reflect.DeepEqual(receipt.Intent.Intervals,groupIDs(group)){return nil,zero,false,ErrCorrupt}
 after:=before
 after.NextUSN=group[len(group)-1].Batch.NextUSN
 var buf bytes.Buffer
 z,err:=gzip.NewWriterLevel(&buf,gzip.BestSpeed)
 if err!=nil{return nil,zero,false,err}
 encode:=json.NewEncoder(z)
 err=func()error{
  if err:=encode.Encode(observationArchiveHeader{observationArchiveVersion,before,after,receipt});err!=nil{return err}
  var sourceBytes,historyBytes int64
  for _,seg:=range group{
   if err:=ctx.Err();err!=nil{return err}
   raw,err:=readNativeProofFile(filepath.Join(dir,seg.Name),maxEnvelopeBytes)
   if err!=nil{return err}
   sourceBytes+=int64(len(raw))
   if sourceBytes>MaxPublicationGroupBytes{return ErrCapacity}
   actual,err:=decodeCaptureEnvelope(seg.Name,raw,after,nil)
   if err!=nil||!reflect.DeepEqual(actual,seg){return errors.Join(err,ErrCorrupt)}
   history,err:=readNativeProofFile(historyPath(dir,seg),maxEnvelopeBytes)
   if err!=nil{return err}
   historyBytes+=int64(len(history))
   if historyBytes>maxObservationArchiveHistoryBytes{return ErrCapacity}
   decoded,err:=decodeDirectoryHistory(history)
   if err!=nil||!archiveHistoryValid(before,seg,decoded){return errors.Join(err,ErrCorrupt)}
   if err:=encode.Encode(observationArchiveEntry{raw,history});err!=nil{return err}
  }
  return ctx.Err()
 }()
 if err:=errors.Join(err,z.Close());err!=nil{return nil,zero,false,err}
 if buf.Len()==0||buf.Len()>maxObservationArchiveEncodedBytes{return nil,zero,false,ErrCapacity}
 payload:=buf.Bytes()
 witness:=ObservationArchiveWitness{observationArchiveVersion,before,after,receipt.SHA256,retentionHash(payload),uint64(len(payload))}
 return payload,witness,true,nil
}

// DecodeObservationArchive accepts only the exact compressed bytes named in
// the authority witness, for the requested original source cursor. No
// filesystem extraction, arbitrary filenames or synthetic intervals.
func DecodeObservationArchive(ctx context.Context,payload []byte,w ObservationArchiveWitness,before Cursor)(ArchivedObservationGroup,error){
 return decodeObservationArchive(ctx,payload,w,before,nil)
}

// Independent verification can compare each decompressed original byte
// sequence while decoding; no second compression pass is necessary.
func decodeObservationArchive(ctx context.Context,payload []byte,w ObservationArchiveWitness,before Cursor,verify func(Segment,observationArchiveEntry)error)(ArchivedObservationGroup,error){
 var zero ArchivedObservationGroup
 if ctx==nil||w.Version!=observationArchiveVersion||w.Before!=before||
  w.Bytes!=uint64(len(payload))||w.Bytes==0||w.Bytes>maxObservationArchiveEncodedBytes||
  !validCaptureSHA256(w.SHA256)||retentionHash(payload)!=w.SHA256||
  !validCaptureSHA256(w.SourceReceiptSHA256)||!sameIdentity(before,w.After){return zero,ErrCorrupt}
 if err:=validateCursor(before);err!=nil{return zero,err}
 if err:=validateCursor(w.After);err!=nil{return zero,err}
 if err:=ctx.Err();err!=nil{return zero,err}
 input:=bytes.NewReader(payload)
 z,err:=gzip.NewReader(input)
 if err!=nil{return zero,errors.Join(err,ErrCorrupt)}
 defer z.Close()
 z.Multistream(false)
 limited:=&io.LimitedReader{R:z,N:maxObservationArchiveDecodedBytes+1}
 dec:=json.NewDecoder(limited)
 dec.DisallowUnknownFields()
 var head observationArchiveHeader
 if err:=dec.Decode(&head);err!=nil{return zero,errors.Join(err,ErrCorrupt)}
 if head.Version!=w.Version||head.Before!=before||head.After!=w.After||head.Receipt.SHA256!=w.SourceReceiptSHA256{return zero,ErrCorrupt}
 if err:=validateGroupReceipt(head.Receipt,before);err!=nil{return zero,err}
 ids:=head.Receipt.Intent.Intervals
 if len(ids)==0||ids[len(ids)-1].Next!=w.After.NextUSN{return zero,ErrCorrupt}
 high,err:=strconv.ParseUint(w.After.NextUSN,10,64)
 if err!=nil{return zero,err}
 var result ArchivedObservationGroup
 var sourceBytes,historyBytes int64
 totalRecords:=0
 for _,id:=range ids{
  if err:=ctx.Err();err!=nil{return zero,err}
  var entry observationArchiveEntry
  if err:=dec.Decode(&entry);err!=nil{return zero,errors.Join(err,ErrCorrupt)}
  sourceBytes+=int64(len(entry.Envelope))
  historyBytes+=int64(len(entry.History))
  if sourceBytes>MaxPublicationGroupBytes||historyBytes>maxObservationArchiveHistoryBytes{return zero,ErrCorrupt}
  end,err:=strconv.ParseUint(id.Next,10,64)
  if err!=nil||end>high{return zero,ErrCorrupt}
  seg,err:=decodeCaptureEnvelope(segmentNameMust(id.Start),entry.Envelope,w.After,nil)
  if err!=nil||publicationIdentity(seg)!=id{return zero,errors.Join(err,ErrCorrupt)}
  if len(seg.Batch.Records)>MaxPublicationGroupRecords-totalRecords{return zero,ErrCorrupt}
  totalRecords+=len(seg.Batch.Records)
  history,err:=decodeDirectoryHistory(entry.History)
  if err!=nil||!archiveHistoryValid(before,seg,history){return zero,errors.Join(err,ErrCorrupt)}
  if verify!=nil{
   if err:=verify(seg,entry);err!=nil{return zero,err}
  }else{
   result.Segments=append(result.Segments,seg)
   result.history=append(result.history,history)
  }
 }
 // Reaching gzip EOF verifies the checksum. Reject trailing members, data,
 // excess expansion, or unexpected JSON objects.
 var extra any
 if err:=dec.Decode(&extra);err!=io.EOF||limited.N<=0||input.Len()!=0{return zero,ErrCorrupt}
 if err:=ctx.Err();err!=nil{return zero,err}
 return result,nil
}

// ObservationArchiveKey identifies the original source epoch and interval
// start, not the compressed bytes, processing attempt or chosen path.
// A different group or digest at the same cursor must conflict with the
// existing immutable route rather than generate another object name.
func ObservationArchiveKey(before Cursor)(string,error){
 if err:=validateCursor(before);err!=nil{return "",err}
 raw,err:=json.Marshal(struct{Version string; Before Cursor}{"fi-usn-observation-archive-key/1",before})
 if err!=nil{return "",err}
 return retentionHash(raw),nil
}

// VerifyObservationArchiveAgainstSource derives the witness from the
// original committed source receipt and independently read archive bytes.
// The caller must hold native cleanup exclusion and pin the pool file.
// Compare the original envelope AND history bytes, not just retained
// record digests; those alone do not bind native exclusion history.
// This function neither creates a retirement record nor grants deletion.
func VerifyObservationArchiveAgainstSource(ctx context.Context,dir string,before Cursor,payload []byte)(ObservationArchiveWitness,error){
 var zero ObservationArchiveWitness
 if ctx==nil||len(payload)==0||len(payload)>maxObservationArchiveEncodedBytes{return zero,ErrCorrupt}
 if err:=ctx.Err();err!=nil{return zero,err}
 group,err:=ReadCommittedObservationGroup(dir,before)
 if err!=nil||len(group)==0{return zero,errors.Join(err,ErrConflict)}
 var receipt groupReceipt
 if err:=readGroupJSON(groupReceiptPath(dir,before.NextUSN),&receipt);err!=nil{return zero,err}
 if err:=validateGroupReceipt(receipt,before);err!=nil{return zero,err}
 if !reflect.DeepEqual(receipt.Intent.Intervals,groupIDs(group)){return zero,ErrCorrupt}
 after:=before
 after.NextUSN=group[len(group)-1].Batch.NextUSN
 w:=ObservationArchiveWitness{observationArchiveVersion,before,after,receipt.SHA256,retentionHash(payload),uint64(len(payload))}
 at:=0
 _,err=decodeObservationArchive(ctx,payload,w,before,func(seg Segment,entry observationArchiveEntry)error{
  if at>=len(group)||!reflect.DeepEqual(seg,group[at]){return ErrCorrupt}
  at++
  for _,item:=range []struct{path string;raw []byte}{
   {filepath.Join(dir,seg.Name),entry.Envelope},
   {historyPath(dir,seg),entry.History},
  }{
   original,err:=readNativeProofFile(item.path,maxEnvelopeBytes)
   if err!=nil||!bytes.Equal(original,item.raw){return errors.Join(err,ErrCorrupt)}
  }
  return nil
 })
 if err!=nil||at!=len(group){return zero,errors.Join(err,ErrCorrupt)}
 return w,nil
}
