// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.

//go:build windows

package install

import (
 "context"
 _ "embed"
 "errors"
 "fmt"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "time"
)

//go:embed crl_template_prerequisite.ps1
var crlTemplatePrerequisiteScript string

// This domain-wide operation is explicitly separate from local FI
// replacement. Do not execute it as an incidental build/preflight mutation.
func RunCRLTemplatePrerequisite(ca string,provision bool,w io.Writer)error{
 if w==nil||strings.Count(ca,"\\")!=1||strings.ContainsAny(ca,"\r\n\x00"){return errors.New("exact enterprise CA configuration required")}
 root:=os.Getenv("SystemRoot")
 if !filepath.IsAbs(root){return errors.New("Windows SystemRoot unavailable")}
 exe:=filepath.Join(root,"System32","WindowsPowerShell","v1.0","powershell.exe")
 mode:="verify"
 if provision{mode="provision"}
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Minute)
 defer cancel()
 cmd:=exec.CommandContext(ctx,exe,"-NoLogo","-NoProfile","-NonInteractive","-Command",crlTemplatePrerequisiteScript)
 cmd.Env=append(os.Environ(),"FI_CRL_TEMPLATE_CA="+ca,"FI_CRL_TEMPLATE_MODE="+mode)
 output,err:=cmd.CombinedOutput()
 if len(output)!=0{_,_=w.Write(output)}
 if err!=nil{return fmt.Errorf("CRL domain template %s: %w",mode,err)}
 lines:=strings.Split(strings.TrimSpace(string(output)),"\n")
 if len(lines)==0||!strings.HasPrefix(strings.TrimSpace(lines[len(lines)-1]),"FI_CRL_TEMPLATE_PASS ca="+ca+" oid="){return errors.New("CRL template did not return verified publication result")}
 return nil
}
