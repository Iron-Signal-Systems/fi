// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import(
 "context"
 "errors"
 "fmt"
 "testing"
)

func TestCapacityDenialClassification(t *testing.T){
 for _,v:=range []error{ErrWorkingCapacity,ErrVolumeReserve,fmt.Errorf("capture: %w",ErrWorkingCapacity),errors.Join(ErrWorkingCapacity,ErrVolumeReserve)}{
  if !IsCapacityDenial(v){t.Fatalf("capacity denial not retryable: %v",v)}
 }
 for _,v:=range []error{nil,ErrStorageAccountingPoisoned,ErrAccountingAccess,errors.Join(ErrWorkingCapacity,ErrStorageAccountingPoisoned),errors.Join(ErrVolumeReserve,errors.New("cleanup failed"))}{
  if IsCapacityDenial(v){t.Fatalf("unsafe retry: %v",v)}
 }
}
func TestCapacityDenialRetryAndCancellation(t *testing.T){
 calls:=0
 err:=RetryCapacityDenial(context.Background(),func()error{calls++;if calls<3{return ErrWorkingCapacity};return nil})
 if err!=nil||calls!=3{t.Fatalf("retry=%d err=%v",calls,err)}
 calls=0
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 err=RetryCapacityDenial(ctx,func()error{calls++;cancel();return ErrVolumeReserve})
 if !errors.Is(err,context.Canceled)||calls!=1{t.Fatalf("cancel=%d err=%v",calls,err)}
 calls=0
 err=RetryCapacityDenial(context.Background(),func()error{calls++;return errors.Join(ErrWorkingCapacity,ErrStorageAccountingPoisoned)})
 if !errors.Is(err,ErrStorageAccountingPoisoned)||calls!=1{t.Fatalf("poison=%d err=%v",calls,err)}
}
