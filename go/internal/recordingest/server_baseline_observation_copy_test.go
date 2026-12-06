// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
	"context"
    "bytes"
    "encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
    "github.com/jackc/pgx/v5/pgtype"
)

type baselineCopyTestTx struct {
	pgx.Tx
	targets []pgx.Identifier
	batches [][][]any
	short bool
	fail bool
}

func (tx *baselineCopyTestTx) CopyFrom(_ context.Context, table pgx.Identifier, cols []string, src pgx.CopyFromSource) (int64, error) {
	if !reflect.DeepEqual(cols, serverBaselineCopyColumns) { return 0, errors.New("column mismatch") }
	tx.targets = append(tx.targets, table)
	if tx.fail { return 0, errors.New("COPY failed") }
	var rows [][]any
	for src.Next() {
		row, err := src.Values()
		if err != nil { return 0, err }
		rows = append(rows, append([]any(nil), row...))
	}
	if err := src.Err(); err != nil { return 0, err }
	tx.batches = append(tx.batches, rows)
	n := int64(len(rows))
	if tx.short { n-- }
	return n, nil
}

func baselineCopyTestRow(id int64) []any {
	return []any{id, "run", "volume-example", "C:\\", int64(7), int64(8),
		time.Unix(123,0).UTC(), "Complete", `{"path":"example"}`, `{"sha256":"example"}`}
}

func TestServerBaselineObservationCopyBoundedExactRows(t *testing.T) {
	ctx := context.Background()
	raw := &baselineCopyTestTx{}
	tx := privateProjectionTx{Tx:raw,schema:c1GovernedPendingSchema}
	s := &serverBaselineObservationCopyState{}
	for i := int64(1); i <= serverBaselineCopyMaxRows+1; i++ {
		if err := s.add(ctx,tx,baselineCopyTestRow(i),100); err != nil { t.Fatal(err) }
	}
	if s.copied != serverBaselineCopyMaxRows || len(s.rows) != 1 { t.Fatalf("boundary: %+v",s) }
	if err := s.flush(ctx,tx); err != nil { t.Fatal(err) }
	if s.copied != serverBaselineCopyMaxRows+1 || s.calls != 2 || s.bytes != 0 { t.Fatalf("final: %+v",s) }
	var id int64
	for i, batch := range raw.batches {
		if !reflect.DeepEqual(raw.targets[i],pgx.Identifier{c1GovernedPendingSchema,"server_baseline_observation"}) { t.Fatal("pending route lost") }
		for _, row := range batch {
			id++
			if !reflect.DeepEqual(row,baselineCopyTestRow(id)) { t.Fatalf("source row %d changed",id) }
		}
	}
	if id != serverBaselineCopyMaxRows+1 { t.Fatal("row lost") }
}

func TestServerBaselineObservationCopyByteBoundaryAndFailure(t *testing.T) {
	ctx := context.Background()
	raw := &baselineCopyTestTx{}
	tx := privateProjectionTx{Tx:raw,schema:"fi",canonicalDirect:true}
	s := &serverBaselineObservationCopyState{}
	for i := int64(1); i <= 2; i++ {
		if err := s.add(ctx,tx,baselineCopyTestRow(i),serverBaselineCopyMaxBytes/2+1); err != nil { t.Fatal(err) }
	}
	if s.copied != 1 || len(s.rows) != 1 { t.Fatal("byte boundary did not flush") }
	if !reflect.DeepEqual(raw.targets[0],pgx.Identifier{"fi","server_baseline_observation"}) { t.Fatal("canonical route lost") }
	raw.short = true
	if err := s.flush(ctx,tx); err == nil { t.Fatal("short COPY accepted") }
	if s.copied != 1 || s.calls != 1 { t.Fatal("short COPY counted as success") }
	raw.short = false
	raw.fail = true
	if err := s.flush(ctx,tx); err == nil { t.Fatal("COPY error accepted") }
	if s.copied != 1 || s.calls != 1 { t.Fatal("failed COPY counted as success") }
	if err := s.add(ctx,tx,baselineCopyTestRow(0),1); err == nil { t.Fatal("missing parent accepted") }
}

func TestServerBaselineJSONBBytesMatchLegacyStringEncoding(t *testing.T){
    m:=pgtype.NewMap()
    for _,format:=range []int16{pgtype.TextFormatCode,pgtype.BinaryFormatCode}{
        for _,value:=range []any{
            map[string]any{"path":"C:\\example","empty":nil,"list":[]string{},"unicode":"日本語"},
            map[string]any{"sha256":"ABC","available":false},
        }{
            data,err:=json.Marshal(value);if err!=nil{t.Fatal(err)}
            old,err:=m.Encode(pgtype.JSONBOID,format,string(data),nil);if err!=nil{t.Fatal(err)}
            got,err:=m.Encode(pgtype.JSONBOID,format,data,nil);if err!=nil{t.Fatal(err)}
            if !bytes.Equal(old,got){t.Fatal("JSONB wire representation changed")}
        }
    }
}
