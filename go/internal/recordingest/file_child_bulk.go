// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
	"context"
	"fmt"
	"time"

	"github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
	"github.com/jackc/pgx/v5"
)

// Each group is bounded by the selected file observation record/byte envelope.
// Stream rows can outnumber file observations, so each COPY call has a separate
// bounded row count. Child fan-out memory must be measured before larger
// experimental profiles can be considered for production. All writes remain
// in the caller's original generation transaction.
const fileChildCopyMaxRows = 1024

type fileChildBulkTable struct {
	name    string
	columns []string
	rows    [][]any
}

func (t *fileChildBulkTable) copy(ctx context.Context, tx pgx.Tx) error {
	if len(t.rows) == 0 {
		return nil
	}
	if ctx == nil || tx == nil {
		return fmt.Errorf("FI %s child COPY requires transaction and context", t.name)
	}
    limits:=fileBulkLimitsFromContext(ctx)
    for offset:=0;offset<len(t.rows);{
        end:=offset+limits.ChildMaxRows
        if end>len(t.rows){end=len(t.rows)}
        if limits.Name==c1LiveFileBulkProfile{
            end=c1FileChildCopyEnd(t.rows,offset,limits.ChildMaxRows,limits.HashMaxBytes)
        }
		rows := t.rows[offset:end]
		count, err := tx.CopyFrom(ctx, pgx.Identifier{"fi", t.name}, t.columns, pgx.CopyFromRows(rows))
		if err != nil {
			return fmt.Errorf("FI %s child COPY rows %d-%d: %w", t.name, offset+1, end, err)
		}
		if count != int64(len(rows)) {
			return fmt.Errorf("FI %s child COPY rows %d-%d: copied %d of %d", t.name, offset+1, end, count, len(rows))
		}
        offset=end
	}
	return nil
}

type fileChildBulkTables struct {
	prefix    fileChildBulkTable
	reparse   fileChildBulkTable
	inventory fileChildBulkTable
	streams   fileChildBulkTable
	security  fileChildBulkTable
	sacl      fileChildBulkTable
	warnings  fileChildBulkTable
}

func newFileChildBulkTables() fileChildBulkTables {
	return fileChildBulkTables{
		prefix: fileChildBulkTable{"content_prefix_observation", []string{
			"source_record_id", "state", "bytes_observed", "prefix_bytes", "reason_code", "detail",
		}, nil},
		reparse: fileChildBulkTable{"reparse_observation", []string{
			"source_record_id", "state", "data_state", "data_format", "tag", "tag_name", "raw_buffer",
			"substitute_name_utf16le", "print_name_utf16le", "symbolic_link_flags", "reason_code",
		}, nil},
		inventory: fileChildBulkTable{"stream_inventory", []string{
			"source_record_id", "state", "reason_code",
		}, nil},
		streams: fileChildBulkTable{"stream_observation", []string{
			"source_record_id", "stream_ordinal", "kind", "name_utf16le", "stream_type", "raw_name_utf16le",
			"logical_size", "allocated_size",
		}, nil},
		security: fileChildBulkTable{"security_observation", []string{
			"source_record_id", "state", "data_format", "raw_descriptor", "revision", "control", "owner_sid",
			"primary_group_sid", "acl_state", "acl_revision", "acl_size", "reason_code",
		}, nil},
		sacl: fileChildBulkTable{"sacl_observation", []string{
			"source_record_id", "state", "data_format", "raw_descriptor", "revision", "control",
			"acl_state", "acl_revision", "acl_size", "reason_code",
		}, nil},
		warnings: fileChildBulkTable{"observation_warning", []string{
			"source_record_id", "warning_ordinal", "code", "detail",
		}, nil},
	}
}

// copyFileObservationBulkChildren writes child projections in FK order.
// Parent file_observation/metadata rows have already crossed
// their COPY boundary. These tables have the following FK ordering:
// file -> child parent -> stream/ACE child. ACE and hash COPY states are
// deliberately invoked only after their own FK parents exist.
func copyFileObservationBulkChildren(ctx context.Context, tx pgx.Tx, pending []fileObservationBulkPrepared, counters *ntfsStageTimingCounters) error {
    if fileBulkLimitsFromContext(ctx).Name==c1LiveFileBulkProfile{
        if err:=copyC1LiveFileChildTables(ctx,tx,pending,counters);err!=nil{return err}
    }else{
        tables:=newFileChildBulkTables()
        for _,p:=range pending{
            if err:=appendFileChildBulkRows(&tables,p.record);err!=nil{
                return fmt.Errorf("FI file child source record %d (ordinal %d): %w",p.record.sourceRecordID,p.record.ordinal,err)
            }
        }
        for i,table:=range tables.ordered(){
            started:=time.Now()
            if err:=table.copy(ctx,tx);err!=nil{return err}
            recordFileChildStageTime(counters,i,time.Since(started))
        }
    }

	// Content hash and ACE writers are already bounded COPY implementations.
	// Their states are retained, rather than introducing competing writers.
	// All required file/security/SACL parent rows now exist.
	for _, p := range pending {
		record := p.record
		if record.hashes != nil {
			started := time.Now()
            var proof *ntfs.ValidatedDescriptors
            if record.validatedSource!=nil{proof=record.validatedSource.descriptors}
            if err:=projectContentHashesWithProof(ctx,tx,record.sourceRecordID,*record.hashes,proof);err!=nil{
				return fmt.Errorf("FI file child hash source record %d: %w", record.sourceRecordID, err)
			}
			if counters != nil {
				counters.Hashes += time.Since(started)
			}
		}
		started := time.Now()
		if err := projectFileBulkValidatedACEs(ctx,tx,"fi.security_ace",record,record.value.Security.DACL.ACEs,"DACL"); err != nil {
			return fmt.Errorf("FI file child DACL source record %d: %w", record.sourceRecordID, err)
		}
		if counters != nil {
			counters.Security += time.Since(started)
		}
		started = time.Now()
		if err := projectFileBulkValidatedACEs(ctx,tx,"fi.sacl_ace",record,record.value.SACL.ACL.ACEs,"SACL"); err != nil {
			return fmt.Errorf("FI file child SACL source record %d: %w", record.sourceRecordID, err)
		}
		if counters != nil {
			counters.SACL += time.Since(started)
		}
	}
	if counters != nil {
		counters.Observations += int64(len(pending))
	}
	return nil
}

func(t *fileChildBulkTables)ordered()[]*fileChildBulkTable{
    return []*fileChildBulkTable{&t.prefix,&t.reparse,&t.inventory,&t.streams,&t.security,&t.sacl,&t.warnings}
}
func recordFileChildStageTime(c *ntfsStageTimingCounters,i int,elapsed time.Duration){
    if c==nil{return}
    switch i{
    case 0:c.Prefix+=elapsed
    case 1:c.Reparse+=elapsed
    case 2,3:c.Streams+=elapsed
    case 4:c.Security+=elapsed
    case 5:c.SACL+=elapsed
    case 6:c.Warnings+=elapsed
    }
}

// Reference and live paths consume the same row builders. Live does not
// construct seven full child matrices: it completes one FK-ordered table
// at a time, with one bounded row buffer reused after each COPY.
func appendFileChildBulkRows(t *fileChildBulkTables,p fileObservationBulkRecord)error{
    for i,table:=range t.ordered(){
        if err:=visitFileChildRows(p,i,func(row []any)error{
            table.rows=append(table.rows,row)
            return nil
        });err!=nil{return err}
    }
    return nil
}

func visitFileChildRows(p fileObservationBulkRecord,stage int,emit func([]any)error)error{
    id:=p.sourceRecordID
    v:=p.value
    switch stage{
    case 0:
	if v.ContentPrefix != nil {
        var observed any
        var prefix []byte
        var err error
        if p.validatedSource!=nil&&p.validatedSource.descriptors!=nil&&p.validatedSource.descriptors.ContentPrefixValidated{
            observed,prefix,err=prepareValidatedContentPrefixProjection(*v.ContentPrefix,p.validatedSource.descriptors.ContentPrefix)
        }else{
            observed,prefix,err=prepareContentPrefixProjection(*v.ContentPrefix)
        }
		if err != nil {
			return err
		}
		if err:=emit([]any{id, string(v.ContentPrefix.State), observed, prefix,
			nullString(v.ContentPrefix.ReasonCode), nullString(v.ContentPrefix.Detail)});err!=nil{return err}
	}

    case 1:
	raw, err := decodeBase64URL(v.Reparse.RawBufferBase64URL, false, "reparse.raw_buffer")
	if err != nil {
		return err
	}
	substitute, err := decodeBase64URL(v.Reparse.SubstituteNameUTF16LEBase64URL, false, "reparse.substitute_name")
	if err != nil {
		return err
	}
	printName, err := decodeBase64URL(v.Reparse.PrintNameUTF16LEBase64URL, false, "reparse.print_name")
	if err != nil {
		return err
	}
	var tag any
	if v.Reparse.Tag != "" {
		parsed, e := parseUintFlexible(v.Reparse.Tag, 32, "reparse.tag")
		if e != nil {
			return e
		}
		tag = int64(parsed)
	}
	var flags any
	if v.Reparse.SymbolicLinkFlags != "" {
		parsed, e := parseUintFlexible(v.Reparse.SymbolicLinkFlags, 32, "reparse.symbolic_link_flags")
		if e != nil {
			return e
		}
		flags = int64(parsed)
	}
	if err:=emit([]any{id, string(v.Reparse.State), string(v.Reparse.DataState),
		string(v.Reparse.DataFormat), tag, nullString(v.Reparse.TagName), raw, substitute, printName,
		flags, nullString(v.Reparse.ReasonCode)});err!=nil{return err}

    case 2:
	if err:=emit([]any{id, string(v.StreamInventory.State),
		nullString(v.StreamInventory.ReasonCode)});err!=nil{return err}
    case 3:
    var validatedNames []records.ValidatedStreamNames
    reuseNames:=p.validatedSource!=nil&&p.validatedSource.descriptors!=nil&&p.validatedSource.descriptors.PathsAndStreamsValidated
    if reuseNames{
        validatedNames=p.validatedSource.descriptors.StreamNames
        if len(validatedNames)!=len(v.StreamInventory.Streams){return fmt.Errorf("FI validated stream inventory count changed")}
    }
	for i, stream := range v.StreamInventory.Streams {
        var name,rawName []byte
        if reuseNames{
            name,rawName=validatedNames[i].Name,validatedNames[i].RawName
        }else{
            var err error
            name,err=decodeBase64URL(stream.Identity.NameUTF16LEBase64URL,false,"stream.name")
            if err!=nil{return err}
            rawName,err=decodeBase64URL(stream.Identity.RawNameUTF16LEBase64URL,true,"stream.raw_name")
            if err!=nil{return err}
        }
		logical, err := fileBulkNumeric(stream.LogicalSize)
		if err != nil {
			return fmt.Errorf("stream.logical_size: %w", err)
		}
		allocated, err := fileBulkNumeric(stream.AllocatedSize)
		if err != nil {
			return fmt.Errorf("stream.allocated_size: %w", err)
		}
		if err:=emit([]any{id, i + 1, string(stream.Identity.Kind), name,
			nullString(stream.Identity.StreamType), rawName, logical, allocated});err!=nil{return err}
	}

    case 4:
    var row []any
    var err error
    if p.validatedSource!=nil&&p.validatedSource.descriptors!=nil{
        row,err=prepareFileChildSecurityRowFromRaw(id,v.Security,p.validatedSource.descriptors.DACL)
    }else{row,err=prepareFileChildSecurityRow(id,v.Security)}
    if err!=nil{return err}
    return emit(row)
    case 5:
    var row []any
    var err error
    if p.validatedSource!=nil&&p.validatedSource.descriptors!=nil{
        row,err=prepareFileChildSACLRowFromRaw(id,v.SACL,p.validatedSource.descriptors.SACL)
    }else{row,err=prepareFileChildSACLRow(id,v.SACL)}
    if err!=nil{return err}
    return emit(row)
    case 6:
	for i, warning := range v.Warnings {
		if err:=emit([]any{id, i + 1, warning.Code, nullString(warning.Detail)});err!=nil{return err}
	}
    default:return fmt.Errorf("FI unknown file child stage %d",stage)
    }
    return nil
}

func copyC1LiveFileChildTables(ctx context.Context,tx pgx.Tx,pending []fileObservationBulkPrepared,counters *ntfsStageTimingCounters)error{
    limits:=fileBulkLimitsFromContext(ctx)
    tables:=newFileChildBulkTables()
    for stage,table:=range tables.ordered(){
        started:=time.Now()
        bytes:=0
        flush:=func()error{
            // emit already enforced both live bounds. Do not rescan
            // every value to recompute the exact same COPY partition.
            if len(table.rows)==0{return nil}
            copied,err:=tx.CopyFrom(ctx,pgx.Identifier{"fi",table.name},table.columns,pgx.CopyFromRows(table.rows))
            if err!=nil{return fmt.Errorf("FI %s bounded child COPY: %w",table.name,err)}
            if copied!=int64(len(table.rows)){return fmt.Errorf("FI %s bounded child COPY wrote %d of %d",table.name,copied,len(table.rows))}
            clear(table.rows)
            table.rows=table.rows[:0]
            bytes=0
            return nil
        }
        emit:=func(row []any)error{
            size:=fileChildCopyRowBytes(row)
            if len(table.rows)>0&&(len(table.rows)>=limits.ChildMaxRows||size>limits.HashMaxBytes-bytes){
                if err:=flush();err!=nil{return err}
            }
            table.rows=append(table.rows,row)
            bytes+=size
            if len(table.rows)>=limits.ChildMaxRows||bytes>=limits.HashMaxBytes{return flush()}
            return nil
        }
        for i:=range pending{
            p:=&pending[i].record
            if err:=visitFileChildRows(*p,stage,emit);err!=nil{
                return fmt.Errorf("FI file child %s source record %d (ordinal %d): %w",table.name,p.sourceRecordID,p.ordinal,err)
            }
        }
        if err:=flush();err!=nil{return err}
        // Release completed stage storage before starting the next table.
        table.rows=nil
        recordFileChildStageTime(counters,stage,time.Since(started))
    }
    return nil
}

func prepareFileChildSecurityRow(id int64, value records.SecurityObservation) ([]any, error) {
	raw, err := decodeBase64URL(value.RawDescriptorBase64URL, false, "security.raw_descriptor")
	if err != nil {
		return nil, err
	}
    return prepareFileChildSecurityRowFromRaw(id,value,raw)
}

func prepareFileChildSecurityRowFromRaw(id int64,value records.SecurityObservation,raw []byte)([]any,error){
	revision, err := optionalUintValue(value.Revision, 8, "security.revision")
	if err != nil {
		return nil, err
	}
	control, err := optionalUintValue(value.Control, 16, "security.control")
	if err != nil {
		return nil, err
	}
	aclRevision, err := optionalUintValue(value.DACL.Revision, 8, "security.acl_revision")
	if err != nil {
		return nil, err
	}
	aclSize, err := optionalUintValue(value.DACL.Size, 32, "security.acl_size")
	if err != nil {
		return nil, err
	}
	return []any{id, string(value.State), string(value.DataFormat), raw, revision, control,
		nullString(value.OwnerSID), nullString(value.PrimaryGroupSID), nullString(string(value.DACL.State)),
		aclRevision, aclSize, nullString(value.ReasonCode)}, nil
}

func prepareFileChildSACLRow(id int64, value records.SACLObservation) ([]any, error) {
	raw, err := decodeBase64URL(value.RawDescriptorBase64URL, false, "sacl.raw_descriptor")
	if err != nil {
		return nil, err
	}
    return prepareFileChildSACLRowFromRaw(id,value,raw)
}

func prepareFileChildSACLRowFromRaw(id int64,value records.SACLObservation,raw []byte)([]any,error){
	revision, err := optionalUintValue(value.Revision, 8, "sacl.revision")
	if err != nil {
		return nil, err
	}
	control, err := optionalUintValue(value.Control, 16, "sacl.control")
	if err != nil {
		return nil, err
	}
	aclRevision, err := optionalUintValue(value.ACL.Revision, 8, "sacl.acl_revision")
	if err != nil {
		return nil, err
	}
	aclSize, err := optionalUintValue(value.ACL.Size, 32, "sacl.acl_size")
	if err != nil {
		return nil, err
	}
	return []any{id, string(value.State), string(value.DataFormat), raw, revision, control,
		nullString(string(value.ACL.State)), aclRevision, aclSize, nullString(value.ReasonCode)}, nil
}

// Estimate retained COPY row bytes (not PostgreSQL wire bytes or RSS).
// Oversized signed child rows are isolated, never split or truncated.
func c1FileChildCopyEnd(rows [][]any,offset,maxRows,maxBytes int)int{
    end,used:=offset,0
    for end<len(rows)&&end-offset<maxRows{
        size:=fileChildCopyRowBytes(rows[end])
        if end>offset&&size>maxBytes-used{break}
        used+=size
        end++
        if used>=maxBytes{break}
    }
    return end
}

func fileChildCopyRowBytes(row []any)int{
    size:=64+len(row)*32
    for _,v:=range row{
        switch x:=v.(type){
        case []byte:size+=len(x)
        case string:size+=len(x)
        }
    }
    return size
}

// Only complete validated-source proofs may supply descriptor slices.
// Standalone and historical nonproof callers retain the generic projector.
func projectFileBulkValidatedACEs(ctx context.Context,tx pgx.Tx,table string,record fileObservationBulkRecord,
    aces []records.ACEObservation,descriptorKind string)error{
    state,_:=ctx.Value(aceCopyContextKey{}).(*aceCopyState)
    if state!=nil&&record.validatedSource!=nil&&record.validatedSource.descriptors!=nil{
        proof:=record.validatedSource.descriptors
        switch descriptorKind{
        case "DACL":return state.addValidatedACL(ctx,tx,table,record.sourceRecordID,aces,proof.DACL)
        case "SACL":return state.addValidatedACL(ctx,tx,table,record.sourceRecordID,aces,proof.SACL)
        }
    }
    return projectSecurityACEs(ctx,tx,table,record.sourceRecordID,aces)
}
