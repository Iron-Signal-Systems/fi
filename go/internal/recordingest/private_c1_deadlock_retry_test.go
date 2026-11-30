//go:build fi_c1_sor_dev
//
// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
    "context"
    "errors"
    "strings"
    "testing"

    "github.com/jackc/pgx/v5/pgconn"
)

func TestC1DeadlockRetryRequiresAcknowledgedRollback(t *testing.T){
    t.Run("rollback confirmed then succeeds",func(t *testing.T){
        attempts:=0
        err:=privateC1RetryDeadlockedFamily(context.Background(),privateP6Other,func()error{
            attempts++
            if attempts<3 {
                return &privateC1RolledBackDeadlock{cause:&pgconn.PgError{Code:"40P01",Message:"deadlock detected"}}
            }
            return nil
        })
        if err!=nil||attempts!=3{t.Fatalf("want third-attempt success: attempts=%d err=%v",attempts,err)}
    })
    t.Run("raw SQL deadlock is never replayed",func(t *testing.T){
        attempts:=0
        err:=privateC1RetryDeadlockedFamily(context.Background(),privateP6File,func()error{
            attempts++
            return &pgconn.PgError{Code:"40P01",Message:"rollback not confirmed"}
        })
        if err==nil||attempts!=1{t.Fatalf("raw deadlock must fail closed: attempts=%d err=%v",attempts,err)}
    })
    t.Run("uncertain commit is never replayed",func(t *testing.T){
        attempts:=0
        uncertain:=errors.New("COMMIT acknowledgement lost")
        err:=privateC1RetryDeadlockedFamily(context.Background(),privateP6File,func()error{
            attempts++
            return uncertain
        })
        if !errors.Is(err,uncertain)||attempts!=1{t.Fatalf("uncertain commit must fail closed: attempts=%d err=%v",attempts,err)}
    })
    t.Run("exhaustion withholds acceptance",func(t *testing.T){
        attempts:=0
        err:=privateC1RetryDeadlockedFamily(context.Background(),privateP6Other,func()error{
            attempts++
            return &privateC1RolledBackDeadlock{cause:&pgconn.PgError{Code:"40P01",Message:"deadlock detected"}}
        })
        if attempts!=privateC1DeadlockMaxAttempts||err==nil||!strings.Contains(err.Error(),"acceptance withheld"){
            t.Fatalf("expected bounded failure: attempts=%d err=%v",attempts,err)
        }
    })
    t.Run("cancel stops retries",func(t *testing.T){
        ctx,cancel:=context.WithCancel(context.Background())
        defer cancel()
        attempts:=0
        err:=privateC1RetryDeadlockedFamily(ctx,privateP6Other,func()error{
            attempts++
            cancel()
            return &privateC1RolledBackDeadlock{cause:&pgconn.PgError{Code:"40P01"}}
        })
        if !errors.Is(err,context.Canceled)||attempts!=1{t.Fatalf("cancel must stop: attempts=%d err=%v",attempts,err)}
    })
}
