// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody
import("testing";"path/filepath")
func TestSecurityContinuityClassification(t *testing.T){
 state:=t.TempDir()
 for _,name:=range []string{"security-processing.json","security-processing.json.pending","security-processing.json.retention-00000000000000000001.json",".fi-security-continuity-123"}{
  if !IsSecurityContinuityFile(state,filepath.Join(state,name)){t.Fatal("missing continuity",name)}
 }
 for _,name:=range []string{"security-processing.json.group","security-processing.json.stage","security-processing.json.retention-1.json",".fi-security-processing-123","arbitrary.json",filepath.Join("child","security-processing.json")}{
  if IsSecurityContinuityFile(state,filepath.Join(state,name)){t.Fatal("payload misclassified",name)}
 }
}

func TestSecurityReleaseClassification(t *testing.T){
 dir:=t.TempDir()
 hash:="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
 for _,name:=range []string{"release-"+hash+".json",".release-open-123"}{
  if !IsSecurityReleaseFile(dir,filepath.Join(dir,name)){t.Fatal(name)}
 }
 for _,name:=range []string{"release-1.json","batch-"+hash+".json","release-"+hash+".json.tmp",filepath.Join("nested","release-"+hash+".json"),filepath.Join("..","release-"+hash+".json")}{
  if IsSecurityReleaseFile(dir,filepath.Join(dir,name)){t.Fatal("foreign receipt",name)}
 }
}
