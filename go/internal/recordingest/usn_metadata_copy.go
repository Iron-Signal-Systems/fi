// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "errors"
    "fmt"

    "github.com/jackc/pgx/v5"
)

type usnMetadataCopyContextKey struct{}

// Only modern canonical handoffs with no stateful child dependency opt in.
// All rows are bounded and committed by the existing P6 transaction owner.
const usnMetadataCopyMaxRows=1024

var usnHeaderCopyColumns=[]string{
    "source_record_id","source_id","captured_at","collection_method","capture_scope_id",
    "ntfs_volume_id","journal_id","start_usn","next_usn","source_batch_sha256",
    "source_record_count","source_contract_version",
}
var usnExclusionCopyColumns=[]string{
    "source_record_id","source_id","observed_at","capture_scope_id","ntfs_volume_id",
    "journal_id","start_usn","next_usn","original_read_sha256","retained_batch_sha256",
    "excluded_records_sha256","original_record_count","retained_record_count","excluded_record_count",
    "policy","custody_root_identity_method","custody_root_file_reference_number",
    "custody_root_file_sequence_number","native_witness_sha256","before_state_sha256","after_state_sha256",
    "receipt_version","sender_pool_root_identity_method","sender_pool_root_file_reference_number",
    "sender_pool_root_file_sequence_number",
}
type usnMetadataCopyState struct{
    headers,exclusions [][]any
    headerRows,exclusionRows int64
    headerCalls,exclusionCalls int
}
func(b *usnMetadataCopyState)add(ctx context.Context,tx pgx.Tx,header bool,row []any)error{
    if b==nil||ctx==nil||tx==nil{return errors.New("FI USN metadata COPY: invalid transaction")}
    target,cols:=&b.exclusions,usnExclusionCopyColumns
    if header{target,cols=&b.headers,usnHeaderCopyColumns}
    if len(row)!=len(cols){return errors.New("FI USN metadata COPY: invalid column count")}
    *target=append(*target,row)
    if len(*target)>=usnMetadataCopyMaxRows{return b.flush(ctx,tx,header)}
    return nil
}
func(b *usnMetadataCopyState)flush(ctx context.Context,tx pgx.Tx,header bool)error{
    if b==nil||ctx==nil||tx==nil{return errors.New("FI USN metadata COPY: invalid transaction")}
    target,cols,table:=&b.exclusions,usnExclusionCopyColumns,"usn_custody_exclusion"
    if header{target,cols,table=&b.headers,usnHeaderCopyColumns,"usn_volume_header"}
    if len(*target)==0{return nil}
    n,err:=tx.CopyFrom(ctx,pgx.Identifier{"fi",table},cols,pgx.CopyFromRows(*target))
    if err!=nil{return fmt.Errorf("FI USN metadata COPY %s: %w",table,err)}
    if n!=int64(len(*target)){return fmt.Errorf("FI USN metadata COPY %s short write %d of %d",table,n,len(*target))}
    if header{b.headerRows+=n;b.headerCalls++}else{b.exclusionRows+=n;b.exclusionCalls++}
    clear(*target)
    *target=(*target)[:0]
    return nil
}
