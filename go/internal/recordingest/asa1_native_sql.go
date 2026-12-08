//go:build fi_c1_sor_dev

package recordingest

import (
    "context"
    "errors"
)

// The current batch parent must already be registered durably and its
// lifecycle owned by the caller. This creates only a batch-local owner
// of the existing shared adaptive executor; no new worker population.
// Existing registration requires reconciliation before this call.
func newASA1BatchSQLPool(ctx context.Context,dsn,sourceID string,batchID int64,maxWorkers int)(*privateC1FiveSQL,error){
    if ctx==nil||batchID<=0||sourceID==""{return nil,errors.New("ASA-1: native batch identity required")}
    shared,ok:=ctx.Value(c1SharedSQLContextKey{}).(*privateC1FiveSQL)
    if !ok||shared==nil||shared.asa1Cells==nil||shared.dsn!=dsn||shared.maxWorkers!=maxWorkers{
        return nil,errors.New("ASA-1: native shared SQL cells required")
    }
    w,err:=newC1SQLWithOpener(ctx,dsn,"",sourceID,maxWorkers,false,openC1SoRLocalSQL,false,"fi")
    if err!=nil{return nil,err}
    w.asa1BatchID=batchID
    return w,nil
}

func asa1ValidateNativeRows(batchID int64,rows []privateP6Record)error{
    if batchID<=0||len(rows)==0{return errors.New("ASA-1: invalid native SQL batch rows")}
    for i:=range rows{
        if rows[i].sourceBatchID!=batchID||rows[i].signedBatchIndex!=0||!rows[i].valid(){
            return errors.New("ASA-1: row not bound to current exact SQL batch")
        }
    }
    return nil
}
