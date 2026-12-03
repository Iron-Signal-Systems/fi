// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import (
 "errors"
 "fmt"
 "sort"
 "strings"
)

type BoundedRootRole string
const (
 BoundedWorkingRoot BoundedRootRole="working"
 BoundedSenderPool BoundedRootRole="sender-pool"
)

type BoundedRootSpec struct{
 Role BoundedRootRole
 Drive,Path string
 MaxBytes,MinFreeBytes uint64
}

func boundedRootsOverlap(a,b string)bool{
 a,b=strings.ToLower(a),strings.ToLower(b)
 return a==b||strings.HasPrefix(a,b+"\\")||strings.HasPrefix(b,a+"\\")
}

// BoundedRootInventory is structural validation only. Drive letters are
// not proof of physical volume identity or source exclusion authority.
func BoundedRootInventory(working []BoundedRootSpec,pool BoundedRootSpec)([]BoundedRootSpec,error){
 if len(working)==0||len(working)>26||pool.Role!=BoundedSenderPool{
  return nil,errors.New("FI bounded storage requires working roots and one sender pool")
 }
 out:=append([]BoundedRootSpec(nil),working...)
 out=append(out,pool)
 drives:=map[string]bool{}
 for i:=range out{
  s:=&out[i]
  p,err:=normalizeWindowsDirectory(s.Path)
  if err!=nil{return nil,err}
  s.Path=p
  if len(s.Drive)!=1||s.Drive!=p[:1]||s.MaxBytes==0||s.MinFreeBytes==0{
   return nil,fmt.Errorf("FI bounded root drive or capacity invalid: %q",s.Path)
  }
  if i<len(working){
   if s.Role!=BoundedWorkingRoot||drives[s.Drive]{return nil,errors.New("FI requires one working root per configured volume")}
   drives[s.Drive]=true
  }
  for j:=0;j<i;j++{
   if boundedRootsOverlap(out[j].Path,s.Path){return nil,errors.New("FI bounded storage roots overlap")}
   if out[j].Drive==s.Drive&&out[j].MinFreeBytes!=s.MinFreeBytes{
    return nil,errors.New("FI roots on one drive require the same physical free-space reserve")
   }
  }
 }
 sort.Slice(out[:len(working)],func(i,j int)bool{return out[i].Drive<out[j].Drive})
 return out,nil
}

// WorkingAdmission is an overflow-safe decision using measured occupancy
// and outstanding reservations. Cross-process accounting must serialize
// only the short reservation transaction, never the evidence I/O itself.
type WorkingAdmission struct{
 UsedBytes,ReservedBytes,NextBytes,LimitBytes uint64
 VolumeFreeBytes,VolumeReservedBytes,MinFreeBytes uint64
}
var ErrWorkingCapacity=errors.New("FI working storage capacity reached")
var ErrVolumeReserve=errors.New("FI physical volume free-space reserve reached")
func (a WorkingAdmission) Check()error{
 if a.LimitBytes==0||a.MinFreeBytes==0||a.NextBytes==0{return errors.New("FI storage admission requires positive limit, reserve and allocation")}
 if a.UsedBytes>a.LimitBytes||a.ReservedBytes>a.LimitBytes-a.UsedBytes||
  a.NextBytes>a.LimitBytes-a.UsedBytes-a.ReservedBytes{return ErrWorkingCapacity}
 if a.VolumeFreeBytes<a.MinFreeBytes||a.VolumeReservedBytes>a.VolumeFreeBytes-a.MinFreeBytes||
  a.NextBytes>a.VolumeFreeBytes-a.MinFreeBytes-a.VolumeReservedBytes{return ErrVolumeReserve}
 return nil
}
