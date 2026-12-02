package recordingest

import (
 "context"
 "testing"

 "github.com/jackc/pgx/v5"
)

type securityResolvedParentTestTx struct {
 pgx.Tx
 calls int
}
func (tx *securityResolvedParentTestTx) CopyFrom(_ context.Context,_ pgx.Identifier,_ []string,src pgx.CopyFromSource)(int64,error){
 tx.calls++
 var n int64
 for src.Next(){if _,err:=src.Values();err!=nil{return 0,err};n++}
 return n,src.Err()
}

func TestSecurityResolvedParentReuse(t *testing.T){
 ctx:=context.WithValue(context.Background(),privateP6SourceAlreadyInsertedKey{},true)
 pending:=[]securityBulkRecord{{sourceRecordID:7,sourceBatchID:11,ordinal:1},{sourceRecordID:8,sourceBatchID:11,ordinal:2}}
 if err:=validateSecurityResolvedParents(ctx,pending,[]int64{7,8});err!=nil{t.Fatal(err)}
 for _,ids:=range [][]int64{{8,7},{7},{7,0},{7,9}}{
  if err:=validateSecurityResolvedParents(ctx,pending,ids);err==nil{t.Fatalf("invalid source association accepted: %v",ids)}
 }
 if err:=validateSecurityResolvedParents(context.Background(),pending,[]int64{7,8});err==nil{t.Fatal("uncommitted parent accepted")}
 // Embedded nil pgx.Tx intentionally has no working Query/QueryRow.
 // The resolved path must reach COPY without any second SQL lookup.
 tx:=&securityResolvedParentTestTx{}
 profile:=&ingestStageProfile{}
 if err:=copySecurityBulkWithParents(ctx,tx,11,pending,profile,[]int64{7,8});err!=nil{t.Fatal(err)}
 if tx.calls!=1||profile.SecurityBulk.SourceIDsReused!=2||profile.SecurityBulk.IDLookup!=0||
    profile.SecurityBulk.FieldMaxRows!=securityFieldCopyRowsForContext(ctx)||
    profile.SecurityBulk.FieldMaxBytes!=securityFieldCopyBytesForContext(ctx){
  t.Fatalf("unexpected copy/lookup telemetry: %+v",profile.SecurityBulk)
 }
}
