// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package capturecapacity

import("errors";"sync")

// GroupLease delegates only a single already admitted reservation. It
// cannot create capacity, credit reclaimed bytes, or outlive its owner.
// The caller must settle it before publishing any sender-visible release.
type GroupLease struct{
 mu sync.Mutex
 parent Authority
 finish func(uint64)error
 total,growth,pending uint64
 closed,uncertain bool
}

func(a Authority) BeginGroup(peak uint64)(*GroupLease,error){
 if !a.Valid(){return nil,ErrAuthority}
 if peak==0{return &GroupLease{parent:a},nil}
 finish,err:=a.Begin(peak);if err!=nil{return nil,err}
 return &GroupLease{parent:a,finish:finish,total:peak},nil
}
func(g *GroupLease) Authority()Authority{
 return Authority{Reserve:g.reserve,Poison:g.poison}
}
func(g *GroupLease) reserve(n uint64)(func(uint64)error,error){
 g.mu.Lock();defer g.mu.Unlock()
 if g.closed||g.uncertain||n==0||n>g.total-g.growth-g.pending{
  g.uncertain=true
  return nil,errors.Join(ErrAuthority,g.parent.Poison())
 }
 g.pending+=n
 settled:=false
 return func(actual uint64)error{
  g.mu.Lock();defer g.mu.Unlock()
  if settled||g.closed||g.uncertain||actual>n{
   g.uncertain=true
   return errors.Join(ErrAuthority,g.parent.Poison())
  }
  settled=true
  g.pending-=n
  g.growth+=actual
  return nil
 },nil
}
func(g *GroupLease) poison()error{
 g.mu.Lock();defer g.mu.Unlock()
 g.uncertain=true
 return g.parent.Poison()
}
func(g *GroupLease) Close()error{
 g.mu.Lock();defer g.mu.Unlock()
 if g.closed{return ErrAuthority}
 g.closed=true
 if g.uncertain||g.pending!=0{return errors.Join(ErrAuthority,g.parent.Poison())}
 if g.finish==nil{if g.growth!=0{return errors.Join(ErrAuthority,g.parent.Poison())};return nil}
 if err:=g.finish(g.growth);err!=nil{return errors.Join(ErrAuthority,err,g.parent.Poison())}
 return nil
}
