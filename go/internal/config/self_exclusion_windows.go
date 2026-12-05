// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package config

import (
 "path/filepath"
 "strings"
 "time"
 "encoding/hex"
)

// WindowsSelfExclusionRoots derives traversal boundaries from the protected
// operational config. No additional service or per-producer policy exists.
// The native USN and Security admission contracts remain separate: a path
// match alone is NOT evidence of FI activity or native identity.
func (c Config) WindowsSelfExclusionRoots() []string {
 s:=c.Storage
 roots:=[]string{s.InstallRoot,s.DataRoot,s.CustodyRoot,s.USNCaptureDir,s.SpoolDir,s.StageDir,s.StateDir}
 for _,v:=range c.BoundedStorage.Volumes{roots=append(roots,v.Root)}
 roots=append(roots,c.BoundedStorage.PoolPath)
 return roots
}

// The installer reserves exact same-parent archival names. Recognize only
// its UTC timestamp and 96-bit hex nonce format, never arbitrary FI prefixes.
// A traversal gap is not an authorization to discard native journal events.
func retainedFIArchiveName(name,base string)bool{
 prefix:=base+"-retained-"
 if !strings.HasPrefix(name,prefix){return false}
 suffix:=strings.TrimPrefix(name,prefix)
 if len(suffix)!=41||suffix[16]!='-'{return false}
 if _,err:=time.Parse("20060102T150405Z",strings.ToUpper(suffix[:16]));err!=nil{return false}
 nonce,err:=hex.DecodeString(suffix[17:])
 return err==nil&&len(nonce)==12
}

func WindowsFIInternalNamespace(path string,roots []string)bool{
 if !filepath.IsAbs(path){return false}
 current:=strings.ToLower(filepath.Clean(path))
 for _,root:=range roots{
  if root==""||!filepath.IsAbs(root){continue}
  base:=strings.ToLower(filepath.Clean(root))
  if base==strings.ToLower(filepath.VolumeName(base))+string(filepath.Separator){continue}
  if current==base||strings.HasPrefix(current,base+string(filepath.Separator)){return true}
  // Check just the first segment beneath the configured root's parent.
  parent:=strings.TrimRight(filepath.Dir(base),string(filepath.Separator))+string(filepath.Separator)
  if strings.HasPrefix(current,parent){
   name,_,_:=strings.Cut(strings.TrimPrefix(current,parent),string(filepath.Separator))
   if retainedFIArchiveName(name,filepath.Base(base)){return true}
  }
 }
 return false
}
