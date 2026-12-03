// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package recordingest

import(
 "context"
 "encoding/base64"
 "errors"
 "fmt"
 "strconv"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/securitycapture"
 "github.com/jackc/pgx/v5"
)

// Project the exact original bytes under their signed source-record FK.
// Store binary chunk data once in the typed table, never a second base64
// representation. Individual chunk admission does not assert completeness.
// This projector is not enabled in C1 until the schema and routing gates
// are updated together.
func projectWindowsSecurityRawEvidence(ctx context.Context,tx pgx.Tx,sourceID string,id int64,record SourceRecord)error{
 if ctx==nil||tx==nil||id<=0{return errors.New("FI Security raw projector incomplete")}
 c,data,err:=PrepareWindowsSecurityRawEvidence(sourceID,record.Record.RecordKind,record.Record.Payload)
 if err!=nil{return err}
 tag,err:=tx.Exec(ctx,`
INSERT INTO fi.windows_security_raw_evidence
(source_record_id,source_id,version,anchor_sha256,segment_sequence,previous_sha256,
 segment_sha256,encoded_sha256,encoded_bytes,chunk_index,chunk_count,chunk_data)
VALUES ($1,$2,$3,decode($4,'hex'),$5::text::numeric,decode($6,'hex'),
 decode($7,'hex'),decode($8,'hex'),$9,$10,$11,$12)
`,id,c.SourceID,c.Version,c.AnchorSHA256,strconv.FormatUint(c.Sequence,10),c.PreviousSHA256,c.SegmentSHA256,c.EncodedSHA256,int64(c.EncodedBytes),c.Index,c.Count,data)
 if err!=nil{return fmt.Errorf("FI Security raw chunk insert: %w",err)}
 if tag.RowsAffected()!=1{return errors.New("FI Security raw chunk source FK not conserved")}
 return nil
}

// ReadVerifiedWindowsSecuritySegment operates within a caller-owned
// consistent SQL snapshot. It accepts an exact segment identity, not a
// generation-local assumption about completeness. A missing chunk is an
// incomplete result, while contradictory duplicates fail closed. The caller
// supplies the original validated capture anchor and preceding cursor;
// no current Security log state can establish historic continuity.
func ReadVerifiedWindowsSecuritySegment(ctx context.Context,tx pgx.Tx,anchor securitycapture.Anchor,initial,before securitycapture.Cursor,segmentSHA string)(securitycapture.Segment,securitycapture.Cursor,bool,error){
 var zero securitycapture.Segment
 if ctx==nil||tx==nil||anchor.SourceID==""||before.Sequence==^uint64(0)||len(segmentSHA)!=64||strings.ToLower(segmentSHA)!=segmentSHA{
  return zero,before,false,securitycapture.ErrCorrupt
 }
 rows,err:=tx.Query(ctx,`
SELECT version,source_id,encode(anchor_sha256,'hex'),segment_sequence::text,
 encode(previous_sha256,'hex'),encode(segment_sha256,'hex'),encode(encoded_sha256,'hex'),
 encoded_bytes,chunk_index,chunk_count,chunk_data
FROM fi.windows_security_raw_evidence
WHERE source_id=$1 AND anchor_sha256=decode($2,'hex')
 AND segment_sequence=$3::text::numeric AND segment_sha256=decode($4,'hex')
ORDER BY chunk_index,source_record_id
LIMIT 513
`,anchor.SourceID,initial.SHA256,strconv.FormatUint(before.Sequence+1,10),segmentSHA)
 if err!=nil{return zero,before,false,err}
 defer rows.Close()
 var chunks []securitycapture.RawEvidenceChunk
 for rows.Next(){
  if err:=ctx.Err();err!=nil{return zero,before,false,err}
  if len(chunks)>=securitycapture.MaxRawEvidenceChunks{return zero,before,false,securitycapture.ErrCorrupt}
  var c securitycapture.RawEvidenceChunk
  var seq string
  var n int64
  var data []byte
  if err:=rows.Scan(&c.Version,&c.SourceID,&c.AnchorSHA256,&seq,&c.PreviousSHA256,&c.SegmentSHA256,&c.EncodedSHA256,&n,&c.Index,&c.Count,&data);err!=nil{return zero,before,false,err}
  c.Sequence,err=strconv.ParseUint(seq,10,64)
  if err!=nil||n<=0||n>securitycapture.MaxSegmentBytes||len(data)>securitycapture.RawEvidenceChunkBytes{return zero,before,false,securitycapture.ErrCorrupt}
  c.EncodedBytes=uint64(n)
  c.DataBase64=base64.StdEncoding.EncodeToString(data)
  chunks=append(chunks,c)
 }
 if err:=rows.Err();err!=nil{return zero,before,false,err}
 return verifyStoredSecurityRawChunks(anchor,initial,before,segmentSHA,chunks)
}

// Distinguish missing chunks from invalid or conflicting evidence. Verify
// every available chunk's shape and common identity even on partial results.
func verifyStoredSecurityRawChunks(anchor securitycapture.Anchor,initial,before securitycapture.Cursor,segmentSHA string,chunks []securitycapture.RawEvidenceChunk)(securitycapture.Segment,securitycapture.Cursor,bool,error){
 var zero securitycapture.Segment
 if len(chunks)==0{return zero,before,false,nil}
 first:=chunks[0]
 previous:=-1
 for _,c:=range chunks{
  if err:=securitycapture.ValidateRawEvidenceChunk(c);err!=nil{return zero,before,false,err}
  if c.SourceID!=anchor.SourceID||c.AnchorSHA256!=initial.SHA256||c.Sequence!=before.Sequence+1||
   c.PreviousSHA256!=before.SHA256||c.SegmentSHA256!=segmentSHA||c.EncodedSHA256!=first.EncodedSHA256||
   c.EncodedBytes!=first.EncodedBytes||c.Count!=first.Count||c.Index<=previous{
   return zero,before,false,securitycapture.ErrCorrupt
  }
  previous=c.Index
 }
 if len(chunks)!=first.Count{return zero,before,false,nil}
 seg,next,err:=securitycapture.VerifyRawEvidence(anchor,initial,before,chunks)
 if err!=nil{return zero,before,false,err}
 return seg,next,true,nil
}
