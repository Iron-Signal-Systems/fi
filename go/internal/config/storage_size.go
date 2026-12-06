// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package config

import (
 "errors"
 "math/big"
 "strconv"
 "strings"
)

// ParseStorageSize accepts exact byte counts and binary K/M/G/T suffixes.
// Fractional quantities such as 1.5G must resolve to a whole byte. No
// floating-point rounding, signed values, exponent syntax or overflow.
func ParseStorageSize(value string)(uint64,error){
 invalid:=errors.New("expected unsigned bytes or exact binary size (e.g. 512M, 1.5G, 1T)")
 if len(value)==0||len(value)>64{return 0,invalid}
 unit:=uint64(1)
 switch strings.ToUpper(value[len(value)-1:]){
 case "K":unit=1<<10
 case "M":unit=1<<20
 case "G":unit=1<<30
 case "T":unit=1<<40
 }
 if unit!=1{value=value[:len(value)-1]}
 if len(value)==0{return 0,invalid}
 dot:=-1
 for i,c:=range value{
  if c=='.'&&dot<0&&unit!=1{dot=i;continue}
  if c<'0'||c>'9'{return 0,invalid}
 }
 if dot==0||dot==len(value)-1{return 0,invalid}
 if dot<0{
  n,err:=strconv.ParseUint(value,10,64)
  if err!=nil||n>^uint64(0)/unit{return 0,invalid}
  return n*unit,nil
 }
 r,ok:=new(big.Rat).SetString(value)
 if !ok{return 0,invalid}
 r.Mul(r,new(big.Rat).SetInt(new(big.Int).SetUint64(unit)))
 if !r.IsInt()||!r.Num().IsUint64(){return 0,invalid}
 return r.Num().Uint64(),nil
}

// WorkingStorageLimit is the configured rollover allowance multiplied by
// the number of working windows, not preallocated storage.
func WorkingStorageLimit(rolloverBytes,windows uint64)(uint64,error){
 if rolloverBytes==0||windows==0||rolloverBytes>^uint64(0)/windows{
  return 0,errors.New("invalid or overflowing FI working storage allowance")
 }
 return rolloverBytes*windows,nil
}

// FormatStorageSize emits the largest exact binary integer unit. Nonaligned
// values remain exact bytes rather than rounding the approved allocation.
// Zero is emitted as 0 for settings that explicitly permit zero.
func FormatStorageSize(n uint64) string {
 for _,u:=range []struct{suffix string;bytes uint64}{
  {"t",1<<40},{"g",1<<30},{"m",1<<20},{"k",1<<10},
 }{
  if n!=0&&n%u.bytes==0{return strconv.FormatUint(n/u.bytes,10)+u.suffix}
 }
 return strconv.FormatUint(n,10)
}
