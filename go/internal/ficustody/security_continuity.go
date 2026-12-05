// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import("path/filepath";"strings";"strconv";"fmt";"encoding/hex")

const SecurityContinuityTempPrefix=".fi-security-continuity-"

// Only exact flat checkpoint files and their temporary replacements.
// Frozen preparation includes derived evidence and remains working payload.
func IsSecurityContinuityName(name string)bool{
 name=strings.ToLower(name)
 if name=="security-processing.json"||name=="security-processing.json.pending"{return true}
 const prefix="security-processing.json.retention-"
 if strings.HasPrefix(name,prefix)&&strings.HasSuffix(name,".json"){
  seq:=strings.TrimSuffix(strings.TrimPrefix(name,prefix),".json")
  n,err:=strconv.ParseUint(seq,10,64)
  return err==nil&&n>0&&fmt.Sprintf("%020d",n)==seq
 }
 return strings.HasPrefix(name,SecurityContinuityTempPrefix)&&len(name)>len(SecurityContinuityTempPrefix)&&filepath.Base(name)==name
}

func IsSecurityContinuityFile(state,path string)bool{
 rel,err:=filepath.Rel(state,path)
 return err==nil&&filepath.IsLocal(rel)&&filepath.Base(rel)==rel&&IsSecurityContinuityName(rel)
}

func IsSecurityReleaseFile(release,path string)bool{
 rel,err:=filepath.Rel(release,path)
 if err!=nil||!filepath.IsLocal(rel)||filepath.Base(rel)!=rel{return false}
 name:=strings.ToLower(rel)
 const temp=".release-open-"
 if strings.HasPrefix(name,temp){return len(name)>len(temp)}
 const prefix="release-"
 if !strings.HasPrefix(name,prefix)||!strings.HasSuffix(name,".json"){return false}
 digest:=strings.TrimSuffix(strings.TrimPrefix(name,prefix),".json")
 _,err=hex.DecodeString(digest)
 return len(digest)==64&&err==nil
}
