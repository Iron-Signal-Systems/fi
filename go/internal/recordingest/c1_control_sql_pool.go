//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "errors"
    "fmt"
    "sync"

    "github.com/jackc/pgx/v5"
)

type c1ControlSQLContextKey struct{}

// Control sessions are never used for source COPY, B, or singleton locking.
// Separate pools are pinned to exact DSNs and authenticated roles. The
// READY owner drains all generation runners before closing the pools.
type c1ControlSQLPools struct{
    worker,publisher *c1ControlSQLPool
}
type c1ControlSQLPool struct{
    mu sync.Mutex
    dsn string
    publisher bool
    idle chan *pgx.Conn
    permits chan struct{}
    opened,reused,discarded uint64
}
func newC1ControlSQLPools(max int,workerDSN string)*c1ControlSQLPools{
    makePool:=func(dsn string,publisher bool)*c1ControlSQLPool{
        return &c1ControlSQLPool{dsn:dsn,publisher:publisher,
            idle:make(chan *pgx.Conn,max),permits:make(chan struct{},max)}
    }
    return &c1ControlSQLPools{worker:makePool(workerDSN,false),publisher:makePool("",true)}
}
func openC1ControlSQL(ctx context.Context,dsn string,publisher bool)(*pgx.Conn,error){
    if publisher{return openC1SoRLocalPublisherSQL(ctx,dsn)}
    conn,_,err:=openC1SoRLocalSQL(ctx,dsn,"")
    return conn,err
}

// The lease returns exactly once. Only a confirmed successful operation
// and idle protocol state permit reuse. Failed or ambiguous commits are
// discarded, never retried by the pool. Explicit standalone paths retain
// their original open/close behavior.
func leaseC1ControlSQL(ctx context.Context,dsn string,publisher bool)(*pgx.Conn,func(bool),error){
    if ctx==nil||dsn==""{return nil,nil,errors.New("C1 control SQL: exact context and DSN required")}
    pools,_:=ctx.Value(c1ControlSQLContextKey{}).(*c1ControlSQLPools)
    if pools==nil{
        conn,err:=openC1ControlSQL(ctx,dsn,publisher)
        if err!=nil{return nil,nil,err}
        var once sync.Once
        return conn,func(bool){once.Do(func(){_ = conn.Close(context.Background())})},nil
    }
    p:=pools.worker
    if publisher{p=pools.publisher}
    p.mu.Lock()
    if p.dsn==""&&publisher{p.dsn=dsn}
    matches:=p.dsn==dsn
    p.mu.Unlock()
    if !matches{return nil,nil,errors.New("C1 control SQL: role-bound DSN changed")}
    select{
    case p.permits<-struct{}{}:
    case <-ctx.Done():return nil,nil,ctx.Err()
    }
    var conn *pgx.Conn
    select{
    case conn=<-p.idle:
        if conn.IsClosed()||conn.PgConn().TxStatus()!='I'{
            _=conn.Close(context.Background())
            conn=nil
            p.mu.Lock();p.discarded++;p.mu.Unlock()
        }else{
            p.mu.Lock();p.reused++;p.mu.Unlock()
        }
    default:
    }
    if conn==nil{
        var err error
        conn,err=openC1ControlSQL(ctx,dsn,publisher)
        if err!=nil{<-p.permits;return nil,nil,err}
        p.mu.Lock();p.opened++;p.mu.Unlock()
    }
    var once sync.Once
    release:=func(success bool){once.Do(func(){
        if success&&!conn.IsClosed()&&conn.PgConn().TxStatus()=='I'{
            p.idle<-conn
        }else{
            _=conn.Close(context.Background())
            p.mu.Lock();p.discarded++;p.mu.Unlock()
        }
        <-p.permits
    })}
    return conn,release,nil
}
func(pools *c1ControlSQLPools)close(){
    if pools==nil{return}
    for _,p:=range []*c1ControlSQLPool{pools.worker,pools.publisher}{
        // No admissions remain after the owning scheduler has drained.
        for{
            select{
            case conn:=<-p.idle:_=conn.Close(context.Background())
            default:goto drained
            }
        }
        drained:
        p.mu.Lock()
        fmt.Printf("FI C1 CONTROL SQL STOP publisher=%t opened=%d reused=%d discarded=%d active_leases=%d\n",
            p.publisher,p.opened,p.reused,p.discarded,len(p.permits))
        p.mu.Unlock()
    }
}
