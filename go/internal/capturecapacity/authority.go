// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

// Package capturecapacity defines a producer-local capability to a single
// authenticated storage authority. It is not a second accounting authority.
package capturecapacity

import "errors"

var ErrAuthority=errors.New("FI raw capture capacity authority requires reconciliation")

// Reserve charges peak additional allocation before any source write.
// Finish charges retained growth only after durable source publication.
// Poison must block the affected physical volume until exclusive readback.
type Authority struct{
 Reserve func(uint64)(func(uint64)error,error)
 Poison func()error
}

func(a Authority) Valid()bool{return a.Reserve!=nil&&a.Poison!=nil}
func(a Authority) Fail(err error)error{return errors.Join(ErrAuthority,err,a.Poison())}
func(a Authority) Begin(peak uint64)(func(uint64)error,error){
 if !a.Valid()||peak==0{return nil,ErrAuthority}
 finish,err:=a.Reserve(peak)
 if err!=nil{return nil,err}
 if finish==nil{return nil,a.Fail(errors.New("missing raw reservation settlement"))}
 return func(growth uint64)error{
  if growth>peak{return ErrAuthority}
  return finish(growth)
 },nil
}
