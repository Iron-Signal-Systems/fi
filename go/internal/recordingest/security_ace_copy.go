// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
	"context"
    "encoding/binary"
	"fmt"
	"time"

	"github.com/Iron-Signal-Systems/fi/go/internal/records"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	aceCopyMaxRecords = 1024
	aceCopyMaxBytes   = 2 << 20
)

type aceCopyContextKey struct{}

type aceCopyRow [12]any

type aceCopyBuffer struct {
	rows  []aceCopyRow
	bytes int
}

type aceCopyState struct {
	dacl aceCopyBuffer
	sacl aceCopyBuffer

	daclRows int64
	saclRows int64
	calls    int64
	duration time.Duration
}

// Match the existing File F3 child row and byte budgets. Preserve the
// original per-ACE size bound and all other profiles.
func aceCopyLimits(ctx context.Context)(int,int){
    limits:=fileBulkLimitsFromContext(ctx)
    if limits.Name=="F3"||limits.Name==c1LiveFileBulkProfile{
        return limits.ChildMaxRows,limits.HashMaxBytes
    }
    return aceCopyMaxRecords,aceCopyMaxBytes
}

func newACECopyState() *aceCopyState {
	return &aceCopyState{}
}

func parseACECopyUUID(value string) (any, error) {
	if value == "" {
		return nil, nil
	}

	var parsed pgtype.UUID
	if err := parsed.Scan(value); err != nil {
		return nil, fmt.Errorf("parse FI ACE UUID: %w", err)
	}

	return parsed, nil
}

func prepareACECopyRow(
	sourceRecordID int64,
	value records.ACEObservation,
) ([]any, int, error) {
    raw,err:=decodeBase64URL(value.RawBase64URL,true,"ace.raw")
    if err!=nil{return nil,0,err}
    row,size,err:=prepareACECopyRowFromRaw(sourceRecordID,value,raw)
    if err!=nil{return nil,0,err}
    return row[:],size,nil
}

func prepareACECopyRowFromRaw(sourceRecordID int64,value records.ACEObservation,raw []byte)(aceCopyRow,int,error){
	ordinal, err := parseUint(value.Index, 32, "ace.index")
	if err != nil {
		return aceCopyRow{}, 0, err
	}
	aceType, err := parseUint(value.Type, 8, "ace.type")
	if err != nil {
		return aceCopyRow{}, 0, err
	}
	flags, err := parseUint(value.Flags, 8, "ace.flags")
	if err != nil {
		return aceCopyRow{}, 0, err
	}
	size, err := parseUint(value.Size, 16, "ace.size")
	if err != nil {
		return aceCopyRow{}, 0, err
	}
    return assembleACECopyRow(sourceRecordID,value,raw,int(ordinal),int(aceType),int(flags),int(size))
}

func assembleACECopyRow(sourceRecordID int64,value records.ACEObservation,raw []byte,ordinal,aceType,flags,size int)(aceCopyRow,int,error){
	mask, err := optionalUintValue(value.Mask, 32, "ace.mask")
	if err != nil {
		return aceCopyRow{}, 0, err
	}
	objectFlags, err := optionalUintValue(value.ObjectFlags, 32, "ace.object_flags")
	if err != nil {
		return aceCopyRow{}, 0, err
	}
	objectGUID, err := parseACECopyUUID(value.ObjectTypeGUID)
	if err != nil {
		return aceCopyRow{}, 0, err
	}
	inheritedGUID, err := parseACECopyUUID(value.InheritedObjectTypeGUID)
	if err != nil {
		return aceCopyRow{}, 0, err
	}

	row := aceCopyRow{
		sourceRecordID,
		int(ordinal),
		int(aceType),
		value.TypeName,
		int(flags),
		int(size),
		raw,
		mask,
		objectFlags,
		objectGUID,
		inheritedGUID,
		nullString(value.SID),
	}

	bytes := 192 + len(raw) + len(value.TypeName) +
		len(value.ObjectTypeGUID) +
		len(value.InheritedObjectTypeGUID) +
		len(value.SID)

	return row, bytes, nil
}

func (state *aceCopyState) add(
	ctx context.Context,
	tx pgx.Tx,
	table string,
	sourceRecordID int64,
	ace records.ACEObservation,
) error {
    raw,err:=decodeBase64URL(ace.RawBase64URL,true,"ace.raw")
    if err!=nil{return err}
    row,bytes,err:=prepareACECopyRowFromRaw(sourceRecordID,ace,raw)
    if err!=nil{return err}
    return state.addPrepared(ctx,tx,table,row,bytes)
}

// Walk the exact already-validated descriptor bytes. The original validator
// proved every signed interpreted ACE (including its base64) equals the
// descriptor's parsed ACE. No new decoding, encoding, or byte copy is needed.
// All slices remain immutable until the bounded COPY state drains.
func(state *aceCopyState)addValidatedACL(ctx context.Context,tx pgx.Tx,table string,
    sourceRecordID int64,aces []records.ACEObservation,descriptor []byte)error{
    var offsetField int
    switch table{
    case "fi.security_ace":offsetField=16
    case "fi.sacl_ace":offsetField=12
    default:return fmt.Errorf("unsupported FI ACE COPY table %q",table)
    }
    if len(aces)==0{return nil}
    if len(descriptor)<20{return fmt.Errorf("FI validated ACL descriptor missing")}
    offset:=int(binary.LittleEndian.Uint32(descriptor[offsetField:offsetField+4]))
    if offset<20||offset>len(descriptor)-8{return fmt.Errorf("FI validated ACL offset invalid")}
    size:=int(binary.LittleEndian.Uint16(descriptor[offset+2:offset+4]))
    count:=int(binary.LittleEndian.Uint16(descriptor[offset+4:offset+6]))
    if size<8||size>len(descriptor)-offset||count!=len(aces){
        return fmt.Errorf("FI validated ACL bounds or ACE count changed")
    }
    cursor,end:=offset+8,offset+size
    for i,ace:=range aces{
        if cursor>end-4{return fmt.Errorf("FI validated ACE header missing")}
        n:=int(binary.LittleEndian.Uint16(descriptor[cursor+2:cursor+4]))
        if n<4||n>end-cursor{return fmt.Errorf("FI validated ACE length invalid")}
        raw:=descriptor[cursor:cursor+n:cursor+n]
        // The upstream exact descriptor validation proved index, type,
        // flags and size. Read those directly from the binary header.
        row,bytes,err:=assembleACECopyRow(sourceRecordID,ace,raw,i,int(raw[0]),int(raw[1]),n)
        if err!=nil{return err}
        if err=state.addPrepared(ctx,tx,table,row,bytes);err!=nil{return err}
        cursor+=n
    }
    return nil
}

func(state *aceCopyState)addPrepared(ctx context.Context,tx pgx.Tx,table string,row aceCopyRow,bytes int)error{
    var buffer *aceCopyBuffer
    switch table {
	case "fi.security_ace":
		buffer = &state.dacl
	case "fi.sacl_ace":
		buffer = &state.sacl
	default:
		return fmt.Errorf("unsupported FI ACE COPY table %q", table)
	}

	if bytes > aceCopyMaxBytes {
		return fmt.Errorf("FI ACE COPY row exceeds byte limit")
	}

    maxRows,maxBytes:=aceCopyLimits(ctx)
	if len(buffer.rows) > 0 &&
		(len(buffer.rows) >= maxRows ||
			bytes > maxBytes-buffer.bytes) {
		if err := state.flush(ctx, tx, table); err != nil {
			return err
		}
	}

	buffer.rows = append(buffer.rows, row)
	buffer.bytes += bytes

	if len(buffer.rows) >= maxRows {
		return state.flush(ctx, tx, table)
	}

	return nil
}

func (state *aceCopyState) flush(
	ctx context.Context,
	tx pgx.Tx,
	table string,
) error {
	var buffer *aceCopyBuffer
	var identifier pgx.Identifier

	switch table {
	case "fi.security_ace":
		buffer = &state.dacl
		identifier = pgx.Identifier{"fi", "security_ace"}
	case "fi.sacl_ace":
		buffer = &state.sacl
		identifier = pgx.Identifier{"fi", "sacl_ace"}
	default:
		return fmt.Errorf("unsupported FI ACE COPY table %q", table)
	}

	if len(buffer.rows) == 0 {
		return nil
	}

	columns := []string{
		"source_record_id",
		"ace_ordinal",
		"ace_type",
		"type_name",
		"flags",
		"ace_size",
		"raw_ace",
		"access_mask",
		"object_flags",
		"object_type_guid",
		"inherited_object_type_guid",
		"sid",
	}

	expected := int64(len(buffer.rows))
	started := time.Now()

	copied, err := tx.CopyFrom(
		ctx,
		identifier,
		columns,
		pgx.CopyFromSlice(len(buffer.rows),func(i int)([]any,error){return buffer.rows[i][:],nil}),
	)

	state.duration += time.Since(started)

	if err != nil {
		return fmt.Errorf("FI ACE COPY %s: %w", table, err)
	}
	if copied != expected {
		return fmt.Errorf(
			"FI ACE COPY %s wrote %d rows, expected %d",
			table, copied, expected,
		)
	}

	switch table {
	case "fi.security_ace":
		state.daclRows += copied
	case "fi.sacl_ace":
		state.saclRows += copied
	}

	state.calls++
	clear(buffer.rows)
    buffer.rows = buffer.rows[:0]
	buffer.bytes = 0

	return nil
}

func (state *aceCopyState) flushAll(
	ctx context.Context,
	tx pgx.Tx,
) error {
	if err := state.flush(ctx, tx, "fi.security_ace"); err != nil {
		return err
	}
	return state.flush(ctx, tx, "fi.sacl_ace")
}
