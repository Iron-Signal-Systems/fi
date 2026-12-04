// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.

//go:build windows

package install

import (
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "testing"
)

func TestEmbeddedCRLTemplatePowerShellParses(t *testing.T){
 exe:=filepath.Join(os.Getenv("SystemRoot"),"System32","WindowsPowerShell","v1.0","powershell.exe")
 // Parse only. No LDAP, CA, certificate, or Windows mutation is executed.
 cmd:=exec.Command(exe,"-NoProfile","-NonInteractive","-Command",`$source=[Console]::In.ReadToEnd(); $tokens=$null; $parseErrors=$null; [void][System.Management.Automation.Language.Parser]::ParseInput($source,[ref]$tokens,[ref]$parseErrors); if ($parseErrors.Count -gt 0) { $parseErrors | Out-String | Write-Output; exit 1 }; Write-Output 'PARSE_PASS'`)
 cmd.Stdin=strings.NewReader(crlTemplatePrerequisiteScript)
 output,err:=cmd.CombinedOutput()
 if err!=nil||strings.TrimSpace(string(output))!="PARSE_PASS"{t.Fatalf("embedded CRL template script syntax: %v: %s",err,output)}
}

func TestCRLDomainTemplatePlanReadback(t *testing.T){
 hash:=strings.Repeat("a",64)
 for _,tc:=range []struct{line string;ok bool}{
  {"FI_CRL_TEMPLATE_PLAN state=create oid= digest="+hash,true},
  {"FI_CRL_TEMPLATE_PLAN state=publish oid=1.2.3 digest="+hash,true},
  {"FI_CRL_TEMPLATE_PLAN state=ready oid=1.2.3 digest="+hash,true},
  {"FI_CRL_TEMPLATE_PLAN state=create oid=1.2.3 digest="+hash,false},
  {"FI_CRL_TEMPLATE_PLAN state=publish oid= digest="+hash,false},
  {"FI_CRL_TEMPLATE_PLAN state=ready oid= digest="+hash,false},
  {"FI_CRL_TEMPLATE_PLAN state=overwrite oid=1.2.3 digest="+hash,false},
  {"FI_CRL_TEMPLATE_PLAN state=ready oid=1.2.3 digest=bad",false},
  {"FI_CRL_TEMPLATE_PASS ca=wrong oid=1.2.3",false},
 }{
  p,err:=parseCRLDomainTemplatePlan("ca.example\\CA","dc.example","CN=Configuration,DC=example",tc.line)
  if (err==nil)!=tc.ok{t.Fatalf("%q: %+v err=%v",tc.line,p,err)}
  if tc.ok&&(p.Digest!=hash||p.DC!="dc.example"){t.Fatalf("plan identity lost: %+v",p)}
 }
}
