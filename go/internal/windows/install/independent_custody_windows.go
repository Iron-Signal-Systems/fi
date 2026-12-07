// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import (
    "bytes"
    "encoding/json"
    "reflect"
	"errors"
	"fmt"
	"os"
	"path/filepath"
    "strings"

	"github.com/Iron-Signal-Systems/fi/go/internal/config"
	"github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
	"github.com/Iron-Signal-Systems/fi/go/internal/windows/usn"
    "github.com/Iron-Signal-Systems/fi/go/internal/securitycapture"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/supportingstate"
	"golang.org/x/sys/windows"
)

type independentCreatedCustody struct {
	object ficustody.IndependentInstallObject
	info os.FileInfo
	previousSDDL string
    seedBytes []byte
}

// Only exact installer-created seed bytes may be removed during rollback.
// Any runtime evidence or changed source anchor retains the sealed tree.
func(c independentCreatedCustody) rollbackIdentityMatches(info os.FileInfo)bool{
 if info==nil||!os.SameFile(c.info,info){return false}
 if c.object.Directory{return info.IsDir()}
 if !info.Mode().IsRegular()||info.Size()!=int64(len(c.seedBytes)){return false}
 if len(c.seedBytes)==0{return true}
 raw,err:=os.ReadFile(c.object.Path)
 return err==nil&&bytes.Equal(raw,c.seedBytes)
}

// provisionIndependentFreshCustody is the fresh-install local custody
// transaction. The caller must already hold the installer transaction,
// have verified the AD role identities, and have stopped every FI service.
// The enclosing ProgramData directory must be an installer-controlled
// native directory. Existing custody, even if empty, is never adopted.
func provisionIndependentFreshCustody(layout ficustody.IndependentLayout, identities IndependentFIIdentities,source ...string)([]ficustody.IndependentObjectWitness,func()error,error){
    if layout.FourProducers(){
        if len(source)!=1||strings.TrimSpace(source[0])==""||strings.TrimSpace(source[0])!=source[0]{return nil,nil,errors.New("FI Security fresh capture requires approved source identity")}
    }else if len(source)!=0{return nil,nil,errors.New("legacy FI custody cannot seed Security capture")}
	sids:=identities.Writers()
	plan,err:=ficustody.IndependentInstallPlan(layout,sids)
	if err!=nil{return nil,nil,err}
    securityPath,sourceID:="",""
    if layout.FourProducers(){
        lane,err:=layout.Producer(ficustody.SecurityProducer)
        if err!=nil{return nil,nil,err}
        securityPath,sourceID=lane.Capture,source[0]
    }
    return provisionFreshCustodyObjects(plan,[]string{layout.Root()},sids,securityPath,sourceID,
        func()([]ficustody.IndependentObjectWitness,error){return ficustody.VerifyIndependentInstalledLayout(layout,sids)})
}

// provisionBoundedFreshCustody is the multi-root fresh installer transaction.
// It deliberately remains separate from activation until all runtime
// consumers honor the bounded contract.
func provisionBoundedFreshCustody(p ficustody.BoundedPlacement,identities IndependentFIIdentities,source string,sourceGUIDs map[string]string)([]ficustody.IndependentObjectWitness,func()error,error){
 return provisionBoundedFreshCustodyWithSeed(p,identities,source,sourceGUIDs,nil)
}
// Production bounded installation supplies a seed derived from the approved
// host and authoritative AD identities; legacy fixture provisioning is not
// an authorization to activate FICollector without it.
func provisionBoundedFreshCustodyWithSeed(p ficustody.BoundedPlacement,identities IndependentFIIdentities,source string,sourceGUIDs map[string]string,seed *supportingstate.State)([]ficustody.IndependentObjectWitness,func()error,error){
 return provisionBoundedFreshCustodyWithNativeSeeds(p,identities,source,sourceGUIDs,seed,nil)
}
func provisionBoundedFreshCustodyWithNativeSeeds(p ficustody.BoundedPlacement,identities IndependentFIIdentities,source string,sourceGUIDs map[string]string,seed *supportingstate.State,native *freshNativeSeedInstall)([]ficustody.IndependentObjectWitness,func()error,error){
    return provisionBoundedFreshCustodyTransaction(p,identities,source,sourceGUIDs,seed,native,false)
}

// The shared-pool candidate reuses the same multi-root transaction and
// rollback. Do not select it from production configuration until native
// seed boundary hashes, authority startup and all runtime routes agree.
func provisionBoundedFreshCustodyTransaction(p ficustody.BoundedPlacement,identities IndependentFIIdentities,source string,sourceGUIDs map[string]string,seed *supportingstate.State,native *freshNativeSeedInstall,spillover bool)([]ficustody.IndependentObjectWitness,func()error,error){
    // The explicit installer candidate must agree with the native seed
    // selector; never seal a seed for a different custody layout.
    if native!=nil&&(native.placement.SharedSpillover!=spillover||!reflect.DeepEqual(native.placement.Placement,p)||!reflect.DeepEqual(native.placement.SourceGUIDs,sourceGUIDs)){return nil,nil,errors.New("FI shared spillover native seed placement mismatch")}
    if strings.TrimSpace(source)==""||strings.TrimSpace(source)!=source{return nil,nil,errors.New("FI bounded Security requires approved source identity")}
    sids:=identities.Writers()
    entries,err:=ficustody.BoundedInstallPlan(p,sids)
    if spillover{entries,err=ficustody.SharedPoolInstallPlan(p,sids)}
    if err!=nil{return nil,nil,err}
    // Check the source inventory before any filesystem mutation. Native
    // readback below independently verifies the actual root volume GUIDs.
    expected:=map[string]bool{}
    for _,lane:=range p.Lanes{expected[lane.Drive]=true}
    if len(expected)!=len(sourceGUIDs){return nil,nil,errors.New("FI bounded source inventory incomplete")}
    for drive:=range expected{if sourceGUIDs[drive]==""{return nil,nil,errors.New("FI bounded native source GUID missing")}}
    var roots []string
    for _,root:=range p.Working{roots=append(roots,root.Path)}
    roots=append(roots,p.SenderPool.Path)
    var plan []ficustody.IndependentInstallObject
    for _,e:=range entries{plan=append(plan,e.Object)}
    lane,err:=p.Lane(p.Anchor[:1],ficustody.SecurityProducer)
    if err!=nil{return nil,nil,err}
    var seeds []freshCustodySeed
    if seed!=nil{
        server,err:=p.Lane(p.Anchor[:1],ficustody.ServerProducer)
        if err!=nil{return nil,nil,err}
        entry,err:=makeSupportingCustodySeed(server.Producer.State,sids,*seed)
        if err!=nil{return nil,nil,err}
        seeds=append(seeds,entry)
    }
    return provisionFreshCustodyObjectsWithNativeSeeds(plan,roots,sids,lane.Producer.Capture,source,
        func()([]ficustody.IndependentObjectWitness,error){
            if spillover{return ficustody.VerifySharedPoolInstalledPlacement(p,sids,sourceGUIDs)}
            return ficustody.VerifyBoundedInstalledPlacement(p,sids,sourceGUIDs)
        },native,seeds...)
}

// Shared transaction: preflight EVERY root before creating any object.
// Never adopt an existing root; rollback treats all volumes as one sealed
// custody set and refuses cleanup if any contains changed/runtime data.
func provisionFreshCustodyObjects(plan []ficustody.IndependentInstallObject,roots []string,sids ficustody.IndependentWriterSIDs,securityPath,sourceID string,verify func()([]ficustody.IndependentObjectWitness,error),seeds ...freshCustodySeed)([]ficustody.IndependentObjectWitness,func()error,error){
 return provisionFreshCustodyObjectsWithNativeSeeds(plan,roots,sids,securityPath,sourceID,verify,nil,seeds...)
}
func provisionFreshCustodyObjectsWithNativeSeeds(plan []ficustody.IndependentInstallObject,roots []string,sids ficustody.IndependentWriterSIDs,securityPath,sourceID string,verify func()([]ficustody.IndependentObjectWitness,error),native *freshNativeSeedInstall,seeds ...freshCustodySeed)([]ficustody.IndependentObjectWitness,func()error,error){
    if len(plan)==0||len(roots)==0||verify==nil||(securityPath=="")!=(sourceID==""){return nil,nil,errors.New("FI fresh custody transaction incomplete")}
    for _,root:=range roots{
        if err:=verifyIndependentFreshRootAbsent(root);err!=nil{return nil,nil,err}
	// Walk every existing ancestor. A symlink/junction cannot redirect
	// creation to a peer or another physical namespace.
	for p:=filepath.Dir(root);;p=filepath.Dir(p){
		wide,err:=windows.UTF16PtrFromString(p)
		if err!=nil{return nil,nil,err}
		attr,err:=windows.GetFileAttributes(wide)
		if err!=nil{return nil,nil,fmt.Errorf("FI custody ancestor %s: %w",p,err)}
		if attr&windows.FILE_ATTRIBUTE_DIRECTORY==0||attr&windows.FILE_ATTRIBUTE_REPARSE_POINT!=0{
			return nil,nil,fmt.Errorf("FI custody ancestor is not a real directory: %s",p)
		}
		if filepath.Dir(p)==p{break}
	}
    }
	created:=make([]independentCreatedCustody,0,len(plan))
    if native!=nil{defer native.close()}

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
            if err!=nil||!c.rollbackIdentityMatches(info){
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
			if err!=nil||!c.rollbackIdentityMatches(info){
				return errors.Join(err,fmt.Errorf("FI rollback refuses changed or nonempty object %s",c.object.Path))
			}
			if err:=os.Remove(c.object.Path);err!=nil{return fmt.Errorf("FI rollback retains %s: %w",c.object.Path,err)}
		}
		return nil
	}
	fail:=func(err error)([]ficustody.IndependentObjectWitness,func()error,error){
		if native!=nil{err=errors.Join(err,native.close())}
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
    for _,seed:=range seeds{
        f,err:=os.OpenFile(seed.path,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
        if err!=nil{return fail(err)}
        info,err:=f.Stat()
        if err!=nil{_ =f.Close();return fail(err)}
        created=append(created,independentCreatedCustody{object:ficustody.IndependentInstallObject{Path:seed.path,SDDL:seed.sddl},info:info,seedBytes:seed.raw})
        prior,err:=captureNamedSecurityDescriptorSDDL(seed.path)
        if err!=nil{_ =f.Close();return fail(err)}
        created[len(created)-1].previousSDDL=prior
        n,err:=f.Write(seed.raw)
        if err!=nil||n!=len(seed.raw){_ =f.Close();return fail(errors.Join(err,errors.New("short fresh custody seed write")))}
        if err:=errors.Join(f.Sync(),f.Close());err!=nil{return fail(err)}
        if !created[len(created)-1].rollbackIdentityMatches(infoForFreshSeed(seed.path)){return fail(errors.New("FI supporting seed bytes differ"))}
    }
    if securityPath!=""{
        seed:=securitycapture.NewAnchor(sourceID,"",true)
        raw,err:=json.Marshal(seed)
        if err!=nil{return fail(err)}
        // Create in the exclusive fresh tree BEFORE restrictive directory
        // ACLs are sealed. The source identity is part of the same approved
        // configuration. No service may create a replacement anchor.
        path:=filepath.Join(securityPath,"anchor.json")
        if _,err:=securitycapture.Open(securityPath,seed,securitycapture.MaxSegmentBytes);err!=nil{return fail(err)}
        info,err:=os.Lstat(path)
        if err!=nil{return fail(err)}
        leaf,err:=ficustody.IndependentLeafSDDL(sids,ficustody.SecurityProducer,ficustody.ACLProducerCapture)
        if err!=nil{return fail(err)}
        // Same exact role boundary on this file, with no directory
        // inheritance flags. Keep it protected from subsequent ACL changes.
        leaf=strings.ReplaceAll(leaf,"OICI","")
        created=append(created,independentCreatedCustody{
            object:ficustody.IndependentInstallObject{Path:path,SDDL:leaf},
            info:info,seedBytes:raw,
        })
        if !created[len(created)-1].rollbackIdentityMatches(info){return fail(errors.New("FI Security anchor bytes differ"))}
        prior,err:=captureNamedSecurityDescriptorSDDL(path)
        if err!=nil{return fail(err)}
        created[len(created)-1].previousSDDL=prior
    }
    if native!=nil{
        if err:=native.create(sids,&created);err!=nil{return fail(err)}
    }
	// Seal leaves before their enclosing read-only parents. Protected child
	// descriptors cannot inherit a subsequently applied parent ACE.
	for i:=len(created)-1;i>=0;i--{
		c:=created[i]
		info,err:=os.Lstat(c.object.Path)
		if err!=nil||!os.SameFile(c.info,info){return fail(errors.Join(err,fmt.Errorf("FI custody object changed before ACL seal: %s",c.object.Path)))}
		if err:=withEnabledProcessPrivilege("SeRestorePrivilege",func()error{return setNamedSecurityDescriptorFromSDDL(c.object.Path,c.object.SDDL)});err!=nil{return fail(err)}
	}
	witnesses,err:=verify()
	if err!=nil{return fail(err)}
    if native!=nil{
        if err:=native.commit(sids,created);err!=nil{return fail(err)}
        again,err:=verify()
        if err!=nil||!reflect.DeepEqual(witnesses,again){return fail(errors.Join(err,errors.New("FI installed boundaries changed during native seed publication")))}
    }
    for _,seed:=range seeds{
        if err:=verifyFreshSupportingCustodySeed(seed);err!=nil{return fail(err)}
    }
    if securityPath!=""{
        if err:=verifyFreshSecurityCapturePath(securityPath,sourceID);err!=nil{return fail(err)}
    }
	return witnesses,rollback,nil
}

func verifyIndependentConfigCustody(c ConfigState)error{
 if c.StorageLayout!="independent-v1"{return errors.New("FI independent layout missing")}
 w:=c.IndependentWriters
 if c.ProducerResources.FiveProducerConfigured(){if !c.BoundedStorage.Configured(){return ficustody.ErrAccountingAccess};if err:=w.ValidateFiveProducers();err!=nil{return err}}else if err:=w.ValidateForProducers(c.ProducerResources.Configured());err!=nil{return err}
 if c.BoundedStorage.Configured(){
  // The approved bounded inventory is the sole authority; never attempt
  // to read back the absent legacy sender/stage or unassigned lanes.
  installed,path,err:=config.LoadDefault()
  if err!=nil{return err}
  if c.Presence!=presencePresent||!strings.EqualFold(path,c.Path)||
   installed.Storage.Layout!=c.StorageLayout||installed.Storage.CustodyRoot!=c.CustodyRoot||
   installed.Storage.IndependentWriters!=w||installed.ProducerResources!=c.ProducerResources||
   installed.Collector.USNMode!=c.USNMode||installed.Source.ID!=c.SourceID||
   !reflect.DeepEqual(installed.GovernedRoots,c.GovernedRoots)||
   !sameApprovedBoundedStorage(installed.BoundedStorage,c.BoundedStorage){
   return errors.New("FI bounded custody readback differs from discovered installed configuration")
  }
  native,err:=usn.VerifyBoundedFreshSourcePlacement(installed)
  if err!=nil{return err}
  return verifyBoundedConfigCustodyPlacement(native.Placement,ficustody.IndependentWriterSIDs{Server:w.Server,Governed:w.Governed,USN:w.USN,Sender:w.Sender,Security:w.Security,GovernedObservation:w.GovernedObservation},native.SourceGUIDs)
 }
 var l ficustody.IndependentLayout
 var err error
 if c.ProducerResources.Configured(){l,err=ficustody.NewFourProducerWindowsLayout(c.CustodyRoot)}else{l,err=ficustody.NewIndependentWindowsLayout(c.CustodyRoot)}
 if err!=nil{return err}
 _,err=ficustody.VerifyIndependentInstalledLayout(l,ficustody.IndependentWriterSIDs{Server:w.Server,Governed:w.Governed,USN:w.USN,Sender:w.Sender,Security:w.Security})
 return err
}

// This readback is also safe after activation: only static installed
// objects are checked, not a pristine seed or empty runtime history.
func verifyBoundedConfigCustodyPlacement(p ficustody.BoundedPlacement,w ficustody.IndependentWriterSIDs,guids map[string]string)error{
 _,err:=ficustody.VerifyBoundedInstalledPlacement(p,w,guids)
 return err
}

func verifyFreshSecurityCaptureAnchor(layout ficustody.IndependentLayout,source string)error{
 if !layout.FourProducers()||source==""{return errors.New("FI Security anchor verification requires four-producer source authority")}
 lane,err:=layout.Producer(ficustody.SecurityProducer)
 if err!=nil{return err}
 return verifyFreshSecurityCapturePath(lane.Capture,source)
}

func verifyFreshSecurityCapturePath(path,source string)error{
 entries,err:=os.ReadDir(path)
 if err!=nil{return err}
 if len(entries)!=1||entries[0].Name()!="anchor.json"||!entries[0].Type().IsRegular(){
  return errors.New("FI Security fresh capture must contain only original anchor")
 }
 store,err:=securitycapture.OpenExisting(path,securitycapture.NewAnchor(source,"",true),securitycapture.MaxSegmentBytes)
 if err!=nil{return err}
 if store.Cursor()!=store.InitialCursor(){return errors.New("FI Security fresh capture has runtime history")}
 return nil
}
