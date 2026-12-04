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

type crlDomainTemplatePlan struct {
 CA, DC, NC, State, OID, Digest string
}

func runCRLTemplateOperation(ca,dc,nc,mode,expected string)(string,error){
 if strings.Count(ca,"\\")!=1||strings.ContainsAny(ca+dc+nc,"\r\n\x00"){return "",errors.New("exact enterprise CA configuration required")}
 root:=os.Getenv("SystemRoot")
 if !filepath.IsAbs(root){return "",errors.New("Windows SystemRoot unavailable")}
 exe:=filepath.Join(root,"System32","WindowsPowerShell","v1.0","powershell.exe")
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Minute)
 defer cancel()
 cmd:=exec.CommandContext(ctx,exe,"-NoLogo","-NoProfile","-NonInteractive","-Command",crlTemplatePrerequisiteScript)
 cmd.Env=append(os.Environ(),"FI_CRL_TEMPLATE_CA="+ca,"FI_CRL_TEMPLATE_DC="+dc,"FI_CRL_TEMPLATE_NC="+nc,"FI_CRL_TEMPLATE_MODE="+mode,"FI_CRL_TEMPLATE_EXPECTED="+expected)
 output,err:=cmd.CombinedOutput()
 if err!=nil{return string(output),fmt.Errorf("CRL domain template %s: %w: %s",mode,err,strings.TrimSpace(string(output)))}
 return strings.TrimSpace(string(output)),nil
}

func crlTemplateLastLine(output string)string{
 lines:=strings.Split(strings.TrimSpace(output),"\n")
 return strings.TrimSpace(lines[len(lines)-1])
}

func parseCRLDomainTemplatePlan(ca,dc,nc,output string)(crlDomainTemplatePlan,error){
 p:=crlDomainTemplatePlan{CA:ca,DC:dc,NC:nc}
 fields:=strings.Fields(crlTemplateLastLine(output))
 if len(fields)!=4||fields[0]!="FI_CRL_TEMPLATE_PLAN"||!strings.HasPrefix(fields[1],"state=")||!strings.HasPrefix(fields[2],"oid=")||!strings.HasPrefix(fields[3],"digest="){return p,errors.New("invalid CRL template plan readback")}
 p.State=strings.TrimPrefix(fields[1],"state=")
 p.OID=strings.TrimPrefix(fields[2],"oid=")
 p.Digest=strings.TrimPrefix(fields[3],"digest=")
 if !validSHA256Hex(p.Digest)||(p.State!="ready"&&p.State!="create"&&p.State!="publish")||(p.State=="create"&&p.OID!="")||(p.State!="create"&&p.OID==""){return p,errors.New("invalid CRL template plan state")}
 return p,nil
}

func discoverCRLDomainTemplate(report Report,session *ldapSession)(crlDomainTemplatePlan,error){
 cas,err:=discoverEnterpriseCertificateAuthorities(session,report.AD.ConfigurationNamingContext);if err!=nil{return crlDomainTemplatePlan{},err}
 common:=enterpriseCAsPublishingAll(cas,[]string{fiTransportClientTemplateName,fiBatchSigningTemplateName,fiReceiverTLSTemplateName})
 if len(common)!=1{return crlDomainTemplatePlan{},fmt.Errorf("expected one existing FI issuing CA, observed %v",enterpriseCAConfigurations(common))}
 ca,dc,nc:=common[0].Configuration,report.AD.DomainController,report.AD.ConfigurationNamingContext
 output,err:=runCRLTemplateOperation(ca,dc,nc,"plan","");if err!=nil{return crlDomainTemplatePlan{},err}
 return parseCRLDomainTemplatePlan(ca,dc,nc,output)
}

func applyApprovedCRLDomainTemplate(p crlDomainTemplatePlan)(string,error){
 if !validSHA256Hex(p.Digest){return "",errors.New("missing approved CRL template plan digest")}
 mode:="verify"
 if p.State=="create"||p.State=="publish"{mode="provision"}
 output,err:=runCRLTemplateOperation(p.CA,p.DC,p.NC,mode,p.Digest);if err!=nil{return "",err}
 prefix:="FI_CRL_TEMPLATE_PASS ca="+p.CA+" oid="
 line:=crlTemplateLastLine(output)
 if !strings.HasPrefix(line,prefix){return "",errors.New("CRL template publication not confirmed")}
 oid:=strings.TrimPrefix(line,prefix)
 if oid==""||(p.OID!=""&&oid!=p.OID){return "",errors.New("CRL template OID changed")}
 return oid,nil
}

// Explicit administrative mode remains available for domain-side provisioning.
func RunCRLTemplatePrerequisite(ca string,provision bool,w io.Writer)error{
 if w==nil{return errors.New("CRL template output required")}
 mode:="verify"
 if provision{mode="provision"}
 output,err:=runCRLTemplateOperation(ca,"","",mode,"")
 if output!=""{fmt.Fprintln(w,output)}
 if err!=nil{return err}
 if !strings.HasPrefix(crlTemplateLastLine(output),"FI_CRL_TEMPLATE_PASS ca="+ca+" oid="){return errors.New("CRL template did not return verified publication result")}
 return nil
}
