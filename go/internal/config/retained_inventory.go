// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package config

import (
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "sort"
 "strings"
 "time"
)

type RetainedDirectory struct{
 Path string `json:"path"`
 VolumeSerial uint32 `json:"volume_serial"`
 FileIndex uint64 `json:"file_index"`
}
const maxRetainedDirectories=256

// A recorded identity is not by itself native USN exclusion authority.
func validRetainedDirectoryPath(path string)bool{
 if validateWindowsPath(path)!=nil||len(path)>32767||strings.ContainsAny(path,"#\x00\r\n\t"){return false}
 parts:=strings.Split(path[3:],"\\")
 for _,p:=range parts{if p==""||strings.TrimRight(p," .")!=p||strings.ContainsAny(p,"<>|?*\""){return false}}
 name:=strings.ToLower(parts[len(parts)-1])
 base,suffix,ok:=strings.Cut(name,"-retained-")
 if !ok||base==""||len(suffix)!=41||suffix[16]!='-'{return false}
 if _,err:=time.Parse("20060102T150405Z",strings.ToUpper(suffix[:16]));err!=nil{return false}
 nonce,err:=hex.DecodeString(suffix[17:])
 if err!=nil||len(nonce)!=12{return false}
 for i,p:=range parts{
  if i==len(parts)-1{p=base}
  switch strings.ToLower(p){case "fi","fi-work","fi-pool":return true}
 }
 return false
}

func EncodeRetainedInventory(items []RetainedDirectory)(string,error){
 if len(items)==0{return "",nil}
 if len(items)>maxRetainedDirectories{return "",errors.New("FI retained directory inventory exceeds bound")}
 items=append([]RetainedDirectory(nil),items...)
 sort.Slice(items,func(i,j int)bool{return strings.ToLower(items[i].Path)<strings.ToLower(items[j].Path)})
 seenPath:=map[string]bool{}
 type identity struct{serial uint32;index uint64}
 seenID:=map[identity]bool{}
 for _,item:=range items{
  key:=strings.ToLower(item.Path)
  id:=identity{item.VolumeSerial,item.FileIndex}
  if !validRetainedDirectoryPath(item.Path)||item.FileIndex==0||seenPath[key]||seenID[id]{return "",errors.New("FI retained directory identity invalid or duplicated")}
  seenPath[key],seenID[id]=true,true
 }
 raw,err:=json.Marshal(items)
 if err!=nil||len(raw)>256<<10{return "",errors.New("FI retained inventory encoding exceeds bound")}
 return string(raw),nil
}

func DecodeRetainedInventory(raw string)([]RetainedDirectory,error){
 if raw==""{return nil,nil}
 if len(raw)>256<<10{return nil,errors.New("FI retained inventory exceeds bound")}
 var items []RetainedDirectory
 if err:=json.Unmarshal([]byte(raw),&items);err!=nil{return nil,err}
 canonical,err:=EncodeRetainedInventory(items)
 if err!=nil{return nil,err}
 if canonical!=raw{return nil,errors.New("FI retained inventory is not canonical")}
 return items,nil
}

func ValidateRetainedInventoryScope(raw string,governed []string)error{
 items,err:=DecodeRetainedInventory(raw)
 if err!=nil{return err}
 for _,item:=range items{
  path:=governedRootKey(item.Path)
  for _,g:=range governed{
   root:=governedRootKey(g)
   if path==root||strings.HasPrefix(path,strings.TrimRight(root,"\\")+"\\")||strings.HasPrefix(root,path+"\\"){return errors.New("FI retained directory overlaps governed customer namespace")}
  }
 }
 return nil
}

// RetainedInventoryDigest binds canonical installed configuration to the
// original native seed. Empty inventory preserves existing seed encodings.
func RetainedInventoryDigest(raw string)(string,error){
 if _,err:=DecodeRetainedInventory(raw);err!=nil{return "",err}
 if raw==""{return "",nil}
 sum:=sha256.Sum256([]byte(raw))
 return hex.EncodeToString(sum[:]),nil
}
