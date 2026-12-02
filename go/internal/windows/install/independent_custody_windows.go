// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
	"golang.org/x/sys/windows"
)

type independentCreatedCustody struct {
	object ficustody.IndependentInstallObject
	info os.FileInfo
	previousSDDL string
}

// provisionIndependentFreshCustody is the fresh-install local custody
// transaction. The caller must already hold the installer transaction,
// have verified the AD role identities, and have stopped every FI service.
// The enclosing ProgramData directory must be an installer-controlled
// native directory. Existing custody, even if empty, is never adopted.
func provisionIndependentFreshCustody(layout ficustody.IndependentLayout, identities IndependentFIIdentities)([]ficustody.IndependentObjectWitness,func()error,error){
	sids:=identities.Writers()
	plan,err:=ficustody.IndependentInstallPlan(layout,sids)
	if err!=nil{return nil,nil,err}
	if err:=verifyIndependentFreshRootAbsent(layout.Root());err!=nil{return nil,nil,err}
	// Walk every existing ancestor. A symlink/junction cannot redirect
	// creation to a peer or another physical namespace.
	for p:=filepath.Dir(layout.Root());;p=filepath.Dir(p){
		wide,err:=windows.UTF16PtrFromString(p)
		if err!=nil{return nil,nil,err}
		attr,err:=windows.GetFileAttributes(wide)
		if err!=nil{return nil,nil,fmt.Errorf("FI custody ancestor %s: %w",p,err)}
		if attr&windows.FILE_ATTRIBUTE_DIRECTORY==0||attr&windows.FILE_ATTRIBUTE_REPARSE_POINT!=0{
			return nil,nil,fmt.Errorf("FI custody ancestor is not a real directory: %s",p)
		}
		if filepath.Dir(p)==p{break}
	}
	created:=make([]independentCreatedCustody,0,len(plan))
	// Restore descriptors in parent-first order before deleting any empty
	// newly-created objects. Never use RemoveAll or remove an object whose
	// native identity changed, or a publication lock containing bytes.
	rollback:=func()error{
        // Once runtime has created any evidence, keep the ENTIRE native
        // custody tree sealed. Do not restore permissive ACLs on its
        // ancestors or remove an apparently empty publication lock.
        owned:=map[string]bool{}
        for _,c:=range created{owned[filepath.Clean(c.object.Path)]=true}
        for _,c:=range created{
            info,err:=os.Lstat(c.object.Path)
            if err!=nil||!os.SameFile(c.info,info)||(!c.object.Directory&&info.Size()!=0){
                return errors.Join(err,fmt.Errorf("FI independent rollback retains changed or nonempty custody: %s",c.object.Path))
            }
            if c.object.Directory{
                entries,err:=os.ReadDir(c.object.Path)
                if err!=nil{return err}
                for _,entry:=range entries{
                    if !owned[filepath.Join(c.object.Path,entry.Name())]{
                        return fmt.Errorf("FI independent rollback retains sealed custody containing runtime evidence: %s",filepath.Join(c.object.Path,entry.Name()))
                    }
                }
            }
        }
		var failures error
		for _,c:=range created{
			info,err:=os.Lstat(c.object.Path)
			if err!=nil{failures=errors.Join(failures,err);continue}
			if !os.SameFile(c.info,info){failures=errors.Join(failures,fmt.Errorf("FI rollback object changed: %s",c.object.Path));continue}
			if c.previousSDDL!=""{
				failures=errors.Join(failures,restoreNamedSecurityDescriptorFromSDDL(c.object.Path,c.previousSDDL))
			}
		}
		if failures!=nil{return failures}
		for i:=len(created)-1;i>=0;i--{
			c:=created[i]
			info,err:=os.Lstat(c.object.Path)
			if err!=nil||!os.SameFile(c.info,info)||(!c.object.Directory&&info.Size()!=0){
				return errors.Join(err,fmt.Errorf("FI rollback refuses changed or nonempty object %s",c.object.Path))
			}
			if err:=os.Remove(c.object.Path);err!=nil{return fmt.Errorf("FI rollback retains %s: %w",c.object.Path,err)}
		}
		return nil
	}
	fail:=func(err error)([]ficustody.IndependentObjectWitness,func()error,error){
		return nil,nil,errors.Join(err,rollback())
	}
	// Establish the empty tree before applying restrictive descriptors.
	// Creation is exclusive at every object; no path is taken over.
	for _,o:=range plan{
		if o.Directory{
			if err:=os.Mkdir(o.Path,0700);err!=nil{return fail(err)}
		}else{
			f,err:=os.OpenFile(o.Path,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
			if err!=nil{return fail(err)}
			if err:=f.Close();err!=nil{return fail(err)}
		}
		info,err:=os.Lstat(o.Path)
		if err!=nil{return fail(err)}
		created=append(created,independentCreatedCustody{object:o,info:info})
		sddl,err:=captureNamedSecurityDescriptorSDDL(o.Path)
		if err!=nil{return fail(err)}
		created[len(created)-1].previousSDDL=sddl
	}
	// Seal leaves before their enclosing read-only parents. Protected child
	// descriptors cannot inherit a subsequently applied parent ACE.
	for i:=len(created)-1;i>=0;i--{
		c:=created[i]
		info,err:=os.Lstat(c.object.Path)
		if err!=nil||!os.SameFile(c.info,info){return fail(errors.Join(err,fmt.Errorf("FI custody object changed before ACL seal: %s",c.object.Path)))}
		if err:=withEnabledProcessPrivilege("SeRestorePrivilege",func()error{return setNamedSecurityDescriptorFromSDDL(c.object.Path,c.object.SDDL)});err!=nil{return fail(err)}
	}
	witnesses,err:=ficustody.VerifyIndependentInstalledLayout(layout,sids)
	if err!=nil{return fail(err)}
	return witnesses,rollback,nil
}

func verifyIndependentConfigCustody(c ConfigState)error{
 if c.StorageLayout!="independent-v1"{return errors.New("FI independent layout missing")}
 w:=c.IndependentWriters
 if err:=w.ValidateForProducers(c.ProducerResources.Configured());err!=nil{return err}
 var l ficustody.IndependentLayout
 var err error
 if c.ProducerResources.Configured(){l,err=ficustody.NewFourProducerWindowsLayout(c.CustodyRoot)}else{l,err=ficustody.NewIndependentWindowsLayout(c.CustodyRoot)}
 if err!=nil{return err}
 _,err=ficustody.VerifyIndependentInstalledLayout(l,ficustody.IndependentWriterSIDs{Server:w.Server,Governed:w.Governed,USN:w.USN,Sender:w.Sender,Security:w.Security})
 return err
}
