// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//go:build windows

package main

import(
 "encoding/json"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
)

// The prior replacement may have archived FI before a planning error.
// Recover only an explicitly supplied previously reviewed native inventory,
// not arbitrary directories from a scan or an operator-supplied config key.
// Every directory must still be the same native object, an archive sibling
// of an approved FI root, outside governed data, on a clean host.
func loadRetainedRetryInventory(proposalPath,inventoryPath string)(string,error){
 if proposalPath==""||inventoryPath==""{return "",errors.New("FI retry requires explicit fresh config and retained inventory")}
 _,c,err:=readProposedWriteoverConfig(proposalPath)
 if err!=nil{return "",err}
 pd,pf:=os.Getenv("ProgramData"),os.Getenv("ProgramFiles")
 if pd==""||pf==""{return "",errors.New("missing FI installation roots")}
 data,program:=filepath.Join(pd,"FI"),filepath.Join(pf,"FI")
 present,err:=existingFIState(data,program)
 if err!=nil{return "",err}
 if present{return "",errors.New("retained retry requires no active FI installation")}
 roots,err:=writeoverOwnedTrees(data,program,c,c.GovernedRoots)
 if err!=nil{return "",err}
 for _,p:=range roots{
  if strings.EqualFold(p,data){continue} // diagnostic-only root was checked above
  if _,err:=os.Lstat(p);!errors.Is(err,os.ErrNotExist){return "",fmt.Errorf("FI retry active root not absent: %s (%v)",p,err)}
 }
 info,err:=os.Lstat(inventoryPath)
 if err!=nil{return "",err}
 if !info.Mode().IsRegular()||info.Size()<1||info.Size()>256<<10{return "",errors.New("FI retry inventory must be a bounded regular file")}
 raw,err:=os.ReadFile(inventoryPath)
 if err!=nil{return "",err}
 var items []config.RetainedDirectory
 if err:=json.Unmarshal(raw,&items);err!=nil{return "",err}
 return validateRetainedRetryInventory(items,roots,c.GovernedRoots)
}

func validateRetainedRetryInventory(items []config.RetainedDirectory,roots,governed []string)(string,error){
 if len(items)==0{return "",errors.New("empty FI retry inventory")}
 encoded,err:=config.EncodeRetainedInventory(items)
 if err!=nil{return "",err}
 if err:=config.ValidateRetainedInventoryScope(encoded,governed);err!=nil{return "",err}
 for _,item:=range items{
  matched:=false
  for _,root:=range roots{
   if strings.EqualFold(filepath.Dir(item.Path),filepath.Dir(root))&&
      strings.HasPrefix(strings.ToLower(filepath.Base(item.Path)),strings.ToLower(filepath.Base(root))+"-retained-"){matched=true;break}
  }
  if !matched{return "",fmt.Errorf("FI retry archive is outside approved FI root siblings: %s",item.Path)}
  native,err:=retainedDirectoryIdentity(item.Path)
  if err!=nil{return "",err}
  if native.VolumeSerial!=item.VolumeSerial||native.FileIndex!=item.FileIndex{return "",fmt.Errorf("FI retry native identity changed: %s",item.Path)}
 }
 return encoded,nil
}
