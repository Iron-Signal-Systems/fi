//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package recordingest

import(
    "context"
    "errors"
    "fmt"

    "github.com/jackc/pgx/v5"
)

const asa1RestartChunk=512
type asa1RestartMarker struct{
    name string
    acceptance asa1Acceptance
}

// At restart, classify only the bounded current READY inventory using
// indexed native stable identities. No historical accepted-table scan,
// no original payload reads, no INSERT/DELETE, no guessing from counts.
// A registered but unaccepted parent may contain independently committed
// fragments: it must remain in custody and requires explicit recovery.
func classifyASA1Restart(ctx context.Context,tx pgx.Tx,items []asa1AItem)([]asa1RestartMarker,error){
    if ctx==nil||tx==nil||len(items)>65536{return nil,errors.New("ASA-1 restart: invalid inventory")}
    var markers []asa1RestartMarker
    for offset:=0;offset<len(items);offset+=asa1RestartChunk{
        end:=offset+asa1RestartChunk;if end>len(items){end=len(items)}
        chunk:=items[offset:end]
        sources,batches:=make([]string,len(chunk)),make([]string,len(chunk))
        for i,item:=range chunk{
            r:=item.ready.Receipt
            if err:=r.Validate();err!=nil{return nil,err}
            sources[i]=r.Original.SourceID;batches[i]=r.Original.Entry.BatchID
        }
        rows,err:=tx.Query(ctx,`SELECT i.ordinal,b.source_batch_id,a.independent_proof_sha256
          FROM unnest($1::text[],$2::text[]) WITH ORDINALITY AS i(source_id,batch_id,ordinal)
          JOIN fi.source_batch b ON b.rolling_source_id=i.source_id AND b.batch_id=i.batch_id
          LEFT JOIN fi.asa1_batch_acceptance a ON a.source_batch_id=b.source_batch_id
          ORDER BY i.ordinal`,sources,batches)
        if err!=nil{return nil,err}
        var found []asa1RestartMarker
        var last int64
        for rows.Next(){
            var ordinal,id int64
            var proof []byte
            if err=rows.Scan(&ordinal,&id,&proof);err!=nil{rows.Close();return nil,err}
            if ordinal<=last||ordinal<1||ordinal>int64(len(chunk))||id<1{rows.Close();return nil,errors.New("ASA-1 restart: invalid stable identity result")}
            last=ordinal
            item:=chunk[ordinal-1]
            if len(proof)==0{
                rows.Close()
                return nil,fmt.Errorf("ASA-1 restart: registered unaccepted batch %s/%s SQL id %d requires explicit partial-write recovery; original retained",sources[ordinal-1],batches[ordinal-1],id)
            }
            if len(proof)!=32{rows.Close();return nil,errors.New("ASA-1 restart: invalid acceptance proof")}
            a:=asa1Acceptance{SQLBatchID:id,Ready:item.ready}
            copy(a.Proof[:],proof)
            found=append(found,asa1RestartMarker{name:item.name,acceptance:a})
        }
        err=rows.Err();rows.Close();if err!=nil{return nil,err}
        // Exact readback checks every receipt/artifact identity, marker
        // version and committed totals, not just existence of a proof.
        for _,m:=range found{
            if err=readASA1Acceptance(ctx,tx,m.acceptance);err!=nil{return nil,fmt.Errorf("ASA-1 restart: accepted identity conflict: %w",err)}
            markers=append(markers,m)
        }
    }
    return markers,nil
}
func loadASA1RestartMarkers(ctx context.Context,dsn string,items []asa1AItem)([]asa1RestartMarker,error){
    if len(items)==0{return nil,nil}
    conn,release,err:=leaseC1ControlSQL(ctx,dsn,false);if err!=nil{return nil,err}
    reusable:=false;defer func(){release(reusable)}()
    tx,err:=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.RepeatableRead,AccessMode:pgx.ReadOnly});if err!=nil{return nil,err}
    defer tx.Rollback(context.Background())
    markers,err:=classifyASA1Restart(ctx,tx,items);if err!=nil{return nil,err}
    if err=tx.Commit(ctx);err!=nil{return nil,err}
    reusable=true
    fmt.Printf("FI ASA1 RESTART READY classified=%d accepted=%d new=%d\n",len(items),len(markers),len(items)-len(markers))
    return markers,nil
}
