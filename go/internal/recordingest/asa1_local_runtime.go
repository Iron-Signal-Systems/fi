//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package recordingest

import(
    "context"
    "errors"
    "fmt"
    "os"
    "path/filepath"
    "strings"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/generationrecorder"
    "github.com/jackc/pgx/v5"
)

type ASA1LocalRuntimeConfig struct{
    CustodyRoot,RecordedRoot,AcceptanceRoot string
    WorkerDSN,PublisherDSN string
    Sources []string
    MaxSQLWorkers,ActiveLimit,ParkLimit int
    BMinWorkers,BMaxWorkers,BQueueDepth,BCPUTarget int
    Poll time.Duration
    MaxCanonicalBytes,MaxEncodedBytes,MaxDataBytes,MaxManifestBytes uint64
}
func(c ASA1LocalRuntimeConfig)bConfig()asa1BConfig{
    return asa1BConfig{DSN:c.WorkerDSN,Trust:asa1BTrustConfig{CustodyRoot:c.CustodyRoot,
        MaxCanonicalBytes:c.MaxCanonicalBytes,MaxEncodedBytes:c.MaxEncodedBytes,MaxDataBytes:c.MaxDataBytes,MaxManifestBytes:c.MaxManifestBytes},
        MinWorkers:c.BMinWorkers,MaxWorkers:c.BMaxWorkers,QueueDepth:c.BQueueDepth,CPUTarget:c.BCPUTarget}
}
func(c ASA1LocalRuntimeConfig)validate() (map[string]bool,error){
    if c.MaxSQLWorkers<1||c.MaxSQLWorkers>privateC1HardSQLWorkersMax||c.ActiveLimit<1||c.ActiveLimit>C1MaxReadyGenerations||
        c.ParkLimit<1||c.ParkLimit>C1MaxReadyGenerations||c.Poll<=0||c.MaxCanonicalBytes==0||c.MaxEncodedBytes==0||
        c.MaxDataBytes==0||c.MaxManifestBytes==0||c.MaxManifestBytes>64<<20||c.MaxManifestBytes>c.MaxCanonicalBytes||
        c.MaxDataBytes>c.MaxCanonicalBytes-c.MaxManifestBytes{return nil,errors.New("ASA-1: invalid runtime bounds")}
    if err:=validateASA1BConfig(c.bConfig());err!=nil{return nil,err}
    w,err:=c1SoRLocalConnectionConfig(c.WorkerDSN);if err!=nil{return nil,err}
    p,err:=c1SoRLocalPublisherConfig(c.PublisherDSN);if err!=nil{return nil,err}
    if w.Host!=p.Host||w.Port!=p.Port||w.Database!=p.Database{return nil,errors.New("ASA-1: worker and publisher must use same local database")}
    paths:=[]string{c.CustodyRoot,c.RecordedRoot,c.AcceptanceRoot}
    for i,path:=range paths{
        if !filepath.IsAbs(path)||filepath.Clean(path)!=path{return nil,errors.New("ASA-1: absolute clean roots required")}
        resolved,err:=filepath.EvalSymlinks(path);if err!=nil{return nil,err}
        if path!=resolved{return nil,errors.New("ASA-1: symlink root forbidden")}
        st,err:=os.Lstat(path);if err!=nil{return nil,err}
        if !st.IsDir(){return nil,errors.New("ASA-1: directory required")}
        for _,prev:=range paths[:i]{
            if path==prev||strings.HasPrefix(path,prev+"/")||strings.HasPrefix(prev,path+"/"){return nil,errors.New("ASA-1: distinct nonnested roots required")}
        }
    }
    if err:=generationrecorder.ValidateRollingAcceptanceRoot(c.AcceptanceRoot);err!=nil{return nil,err}
    if len(c.Sources)==0||len(c.Sources)>65536{return nil,errors.New("ASA-1: bounded source roster required")}
    roster:=make(map[string]bool,len(c.Sources))
    for _,raw:=range c.Sources{
        s:=strings.TrimSpace(raw)
        if s==""||s=="."||s==".."||strings.ContainsAny(s,"/\\\x00")||roster[s]{return nil,errors.New("ASA-1: unsafe or duplicate source")}
        trust,err:=loadInstalledGenerationTrust(s);if err!=nil{return nil,err}
        if trust.Source.SourceID!=s{return nil,errors.New("ASA-1: source registry exact identity mismatch")}
        roster[s]=true
    }
    return roster,nil
}
func asa1RuntimeQueue(c ASA1LocalRuntimeConfig)(*generationrecorder.RollingReadyQueue,error){
    ledger,err:=generationrecorder.NewRollingRecordedLedger(c.RecordedRoot);if err!=nil{return nil,err}
    return generationrecorder.OpenRollingReadyQueue(ledger)
}

// No DDL or ingest. Explicitly require the reviewed candidate schema,
// publisher-only acceptance insertion and read-only worker acceptance
// permissions. Normal legacy mode retains its original preflight.
func preflightASA1Role(ctx context.Context,conn *pgx.Conn,publisher bool)error{
    tx,err:=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.RepeatableRead,AccessMode:pgx.ReadOnly});if err!=nil{return err}
    defer tx.Rollback(context.Background())
    var ok bool
    err=tx.QueryRow(ctx,`SELECT current_setting('server_version_num')::int>=180000
      AND NOT (SELECT rolsuper FROM pg_roles WHERE rolname=current_user)
      AND has_table_privilege(current_user,'fi.asa1_batch_acceptance','SELECT')
      AND has_table_privilege(current_user,'fi.asa1_batch_acceptance','INSERT')=$1
      AND NOT has_table_privilege(current_user,'fi.asa1_batch_acceptance','UPDATE')
      AND NOT has_table_privilege(current_user,'fi.asa1_batch_acceptance','DELETE')
      AND NOT has_table_privilege(current_user,'fi.asa1_batch_acceptance','TRUNCATE')
      AND has_table_privilege(current_user,'fi.asa1_accepted_batch_origin','SELECT')
      AND EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='fi.source_batch'::regclass AND conname='source_batch_origin_ck' AND convalidated)
      AND (SELECT count(*) FROM pg_index WHERE indexrelid IN
        (to_regclass('fi.source_batch_rolling_source_batch_uq'),to_regclass('fi.source_batch_rolling_receipt_uq')) AND indisvalid AND indisunique)=2
      AND NOT (SELECT attnotnull FROM pg_attribute WHERE attrelid='fi.source_batch'::regclass AND attname='recorded_generation_id')`,publisher).Scan(&ok)
    if err!=nil{return err}
    if !ok{return errors.New("ASA-1: candidate schema or acceptance role preflight failed")}
    return tx.Commit(ctx)
}
func preflightASA1LocalDB(ctx context.Context,c ASA1LocalRuntimeConfig)error{
    if err:=c1PreflightCanonicalWorker(ctx,c.WorkerDSN,true);err!=nil{return err}
    w,_,err:=openC1SoRLocalSQL(ctx,c.WorkerDSN,"");if err!=nil{return err}
    defer w.Close(context.Background())
    if err=preflightASA1Role(ctx,w,false);err!=nil{return err}
    p,err:=openC1SoRLocalPublisherSQL(ctx,c.PublisherDSN);if err!=nil{return err}
    defer p.Close(context.Background())
    return preflightASA1Role(ctx,p,true)
}
func PreflightASA1LocalRuntime(ctx context.Context,c ASA1LocalRuntimeConfig)error{
    if ctx==nil{return errors.New("ASA-1: context required")}
    if _,err:=c.validate();err!=nil{return err}
    if _,err:=asa1RuntimeQueue(c);err!=nil{return err}
    return preflightASA1LocalDB(ctx,c)
}
func RunASA1LocalRuntime(ctx context.Context,c ASA1LocalRuntimeConfig)error{
    if ctx==nil{return errors.New("ASA-1: context required")}
    roster,err:=c.validate();if err!=nil{return err}
    q,err:=asa1RuntimeQueue(c);if err!=nil{return err}
    if err=preflightASA1LocalDB(ctx,c);err!=nil{return err}
    shared,closeExecutor,err:=newASA1SharedSQLContext(ctx,c.WorkerDSN,c.MaxSQLWorkers,c.ActiveLimit)
    if err!=nil{return err}
    defer closeExecutor()
    a:=asa1AConfig{DSN:c.WorkerDSN,CustodyRoot:c.CustodyRoot,Semantic:generationrecorder.Config{MaxManifestBytes:c.MaxManifestBytes},
        MaxSQLWorkers:c.MaxSQLWorkers,AllowedSources:roster}
    fmt.Printf("FI ASA1 SOR START a_active=%d a_park=%d sql_max=%d b_min=%d b_max=%d b_queue=%d b_cpu_target=%d sources=%d\n",c.ActiveLimit,c.ParkLimit,c.MaxSQLWorkers,c.BMinWorkers,c.BMaxWorkers,c.BQueueDepth,c.BCPUTarget,len(roster))
    return runASA1ContinuousAccepted(shared,a,c.bConfig(),c.PublisherDSN,q,c.ActiveLimit,c.ParkLimit,c.Poll,
        func(ctx context.Context,m asa1Acceptance)error{
            if err:=ctx.Err();err!=nil{return err}
            if err:=publishASA1RetirementHandoff(c.AcceptanceRoot,m);err!=nil{return err}
            fmt.Printf("FI ASA1 ACCEPTED source=%s batch=%s sql_batch_id=%d records=%d bytes=%d retirement_handoff=true\n",m.Ready.Receipt.Original.SourceID,m.Ready.Receipt.Original.Entry.BatchID,m.SQLBatchID,m.Ready.Receipt.Records,m.Ready.Receipt.DataBytes)
            return nil
        })
}
