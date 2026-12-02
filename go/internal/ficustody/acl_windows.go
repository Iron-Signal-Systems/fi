// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import(
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "os"
 "strings"
 "unsafe"

 "golang.org/x/sys/windows"
)

// CustodyACLWitness is an exact kernel-observed NTFS security descriptor
// audit, not an ACL simulation or signed authorization by itself. Its SHA is
// committed with the initial native source seed; readback must re-prove the
// same physical volume, object identity and DACL before excluding any event.
type CustodyACLWitness struct{
 OwnerSID string `json:"owner_sid"`
 Protected bool `json:"protected"`
 Entries []CustodyACLEntry `json:"entries"`
}
type CustodyACLEntry struct{
 Type uint8 `json:"type"`
 Flags uint8 `json:"flags"`
 Mask uint32 `json:"mask"`
 SID string `json:"sid"`
}

const(
 localSystemSID="S-1-5-18"
 localAdminSID="S-1-5-32-544"
 // Windows file/directory write/delete and GENERIC_WRITE/GENERIC_ALL.
 // READ_CONTROL and SYNCHRONIZE intentionally are not mutation rights.
 custodyMutationMask uint32=
  0x00000002|0x00000004|0x00000010|0x00000040|0x00000100|
  0x00010000|0x00040000|0x00080000|0x40000000|0x10000000
)

// ValidateExclusiveCustodyACL denies unknown/allowable inherited ACEs,
// foreign owner, null DACL, and all identities except SYSTEM, Administrators
// and the exact gMSA identity selected by the FI service configuration.
// No user, authenticated-users or Everyone permission is treated as safe.
func ValidateExclusiveCustodyACL(w CustodyACLWitness,writerSID string)error{
 writer,err:=windows.StringToSid(writerSID)
 if err!=nil||writer==nil{return errors.New("FI custody writer must have a verifiable SID")}
 writerSID=writer.String()
 trusted:=map[string]bool{localSystemSID:true,localAdminSID:true,writerSID:true}
 if !w.Protected||!trusted[w.OwnerSID]{
  return errors.New("FI custody DACL must be explicitly protected with a trusted owner")
 }
 if len(w.Entries)==0||len(w.Entries)>256{
  return errors.New("FI custody DACL must be nonempty and bounded")
 }
 var writerGrant bool
 for _,ace:=range w.Entries{
  if ace.Type!=windows.ACCESS_ALLOWED_ACE_TYPE &&
     ace.Type!=windows.ACCESS_DENIED_ACE_TYPE{
   return errors.New("FI custody DACL contains unsupported ACE type")
  }
  if ace.Flags&windows.INHERITED_ACE!=0{
   return errors.New("FI custody DACL includes inherited ACE")
  }
  if ace.SID==""{
   return errors.New("FI custody DACL contains ACE without native SID")
  }
  if ace.Type==windows.ACCESS_ALLOWED_ACE_TYPE{
   if !trusted[ace.SID]{
    return fmt.Errorf("FI custody DACL grants foreign principal %q; source suppression blocked",ace.SID)
   }
   if ace.SID!=writerSID && ace.Mask&custodyMutationMask!=0{
    return fmt.Errorf("FI custody ACL grants file mutation to %q instead of exact service writer",ace.SID)
   }
   if ace.SID==writerSID && ace.Mask&custodyMutationMask!=0{
    writerGrant=true
   }
  }
 }
 if !writerGrant{
  return errors.New("FI custody DACL does not grant the exact FI service writer identity")
 }
 return nil
}

// InspectExclusiveCustodyACL reads the real named NTFS DACL once. It will
// never modify DACL/SACL, impersonate an operator, take ownership, or repair
// an ambiguous security descriptor. Mutations belong to the installer
// transaction with rollback and independent ACL readback.
func inspectCustodyACLWitness(path string)(CustodyACLWitness,string,error){
 if path==""{return CustodyACLWitness{},"",errors.New("FI custody path missing")}
 info,err:=os.Lstat(path)
 if err!=nil{return CustodyACLWitness{},"",err}
 if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{
  return CustodyACLWitness{},"",errors.New("FI custody protected root is not a real NTFS directory")
 }
 sd,err:=windows.GetNamedSecurityInfo(path,windows.SE_FILE_OBJECT,
  windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
 if err!=nil{return CustodyACLWitness{},"",fmt.Errorf("FI custody native ACL read failed: %w",err)}
 return decodeCustodyACLWitness(sd)
}

// Decode one native security descriptor obtained either by the legacy
// named-path inspection or by the independent handle-bound verifier.
func decodeCustodyACLWitness(sd *windows.SECURITY_DESCRIPTOR)(CustodyACLWitness,string,error){
 if sd==nil{return CustodyACLWitness{},"",errors.New("FI custody native security descriptor missing")}
 owner,_,err:=sd.Owner()
 if err!=nil||owner==nil{return CustodyACLWitness{},"",errors.New("FI custody native owner missing")}
 control,_,err:=sd.Control()
 if err!=nil{return CustodyACLWitness{},"",err}
 dacl,_,err:=sd.DACL()
 if err!=nil||dacl==nil{return CustodyACLWitness{},"",errors.New("FI custody DACL missing or null")}
 if dacl.AceCount==0||dacl.AceCount>256{
  return CustodyACLWitness{},"",errors.New("FI custody native DACL ACE count outside reviewed bounds")
 }
 result:=CustodyACLWitness{
  OwnerSID:owner.String(),Protected:control&windows.SE_DACL_PROTECTED!=0,
  Entries:make([]CustodyACLEntry,0,int(dacl.AceCount)),
 }
 for i:=uint16(0);i<dacl.AceCount;i++{
  var raw *windows.ACCESS_ALLOWED_ACE
  if err:=windows.GetAce(dacl,uint32(i),&raw);err!=nil{return CustodyACLWitness{},"",err}
  if raw==nil{return CustodyACLWitness{},"",errors.New("FI custody ACL contains null ACE")}
  if raw.Header.AceType!=windows.ACCESS_ALLOWED_ACE_TYPE&&
     raw.Header.AceType!=windows.ACCESS_DENIED_ACE_TYPE{
   return CustodyACLWitness{},"",errors.New("FI custody native ACL contains unsupported ACE")
  }
  sid:=(*windows.SID)(unsafe.Pointer(&raw.SidStart))
  if sid==nil{return CustodyACLWitness{},"",errors.New("FI custody native ACE SID missing")}
  result.Entries=append(result.Entries,CustodyACLEntry{
   Type:raw.Header.AceType,Flags:raw.Header.AceFlags,
   Mask:uint32(raw.Mask),SID:sid.String(),
  })
 }
 bytes,err:=json.Marshal(result)
 if err!=nil{return CustodyACLWitness{},"",err}
 sha:=sha256.Sum256(bytes)
 return result,hex.EncodeToString(sha[:]),nil
}


// InspectExclusiveCustodyACL retains the immutable initial-custody contract.
// Administrators and SYSTEM may only read; the exact gMSA must have its
// explicit writer grant. It is deliberately NOT a rotating-spool validator.
func InspectExclusiveCustodyACL(path,expectedWriterSID string)(CustodyACLWitness,string,error){
 w,digest,err:=inspectCustodyACLWitness(path)
 if err!=nil{return CustodyACLWitness{},"",err}
 if err:=ValidateExclusiveCustodyACL(w,expectedWriterSID);err!=nil{
  return CustodyACLWitness{},"",err
 }
 return w,digest,nil
}

const(
 rotatingOwnerRightsSID="S-1-3-4"
 rotatingSpoolReadExecuteMask uint32=0x001200A9
 rotatingSpoolModifyMask uint32=0x001301BF
)

// ValidateRotatingSpoolACL accepts only the exact FI sender-owned replacement
// spool DACL, not arbitrary ownership rights. The real directory owner must be
// the FI gMSA; OWNER RIGHTS suppresses its implicit WRITE_DAC authority.
// No other custody path may use this contract.
func ValidateRotatingSpoolACL(w CustodyACLWitness,writerSID string)error{
 writer,err:=windows.StringToSid(writerSID)
 if err!=nil||writer==nil{return errors.New("FI rotating spool writer must have verifiable SID")}
 if !w.Protected||w.OwnerSID!=writer.String(){
  return errors.New("FI rotating spool requires protected DACL and exact FI writer ownership")
 }
 if len(w.Entries)!=3{return errors.New("FI rotating spool requires exactly three reviewed allow ACEs")}
 requiredFlags:=uint8(windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE)
 required:=map[string]uint32{
  localSystemSID:rotatingSpoolReadExecuteMask,
  localAdminSID:rotatingSpoolReadExecuteMask,
  rotatingOwnerRightsSID:rotatingSpoolModifyMask,
 }
 seen:=make(map[string]bool,3)
 for _,ace:=range w.Entries{
  want,found:=required[ace.SID]
  if !found||seen[ace.SID]||ace.Type!=windows.ACCESS_ALLOWED_ACE_TYPE||
    ace.Flags!=requiredFlags||ace.Mask!=want{
   return fmt.Errorf("FI rotating spool has foreign, duplicate or modified ACE for %q",ace.SID)
  }
  seen[ace.SID]=true
 }
 for sid:=range required{
  if !seen[sid]{return fmt.Errorf("FI rotating spool lacks required SID %q",sid)}
 }
 return nil
}

// InspectRotatingSpoolACL checks the live, kernel-observed DACL against the
// exact sender rollover policy. Caller MUST scope this to the configured
// spool directory; it does not grant native source exclusion elsewhere.
func InspectRotatingSpoolACL(path,expectedWriterSID string)(CustodyACLWitness,string,error){
 w,digest,err:=inspectCustodyACLWitness(path)
 if err!=nil{return CustodyACLWitness{},"",err}
 if err:=ValidateRotatingSpoolACL(w,expectedWriterSID);err!=nil{
  return CustodyACLWitness{},"",err
 }
 return w,digest,nil
}

// ValidateOriginalOrRotatingSpoolACL preserves the exact source-seed DACL
// hash for the initial spool but permits the sender's ONE reviewed rotating
// spool state after an atomic rollover. This is a policy boundary, not a
// historical-seed update or an exemption for other custody directories.
func ValidateOriginalOrRotatingSpoolACL(w CustodyACLWitness,writerSID,originalHash,liveHash string)error{
 if originalHash==""||liveHash==""{
  return errors.New("FI rotating spool requires original and current ACL witness hashes")
 }
 if originalHash==liveHash {
  if err:=ValidateExclusiveCustodyACL(w,writerSID);err==nil{return nil}
 }
 if err:=ValidateRotatingSpoolACL(w,writerSID);err!=nil{
  return fmt.Errorf("FI active spool is neither the original ACL nor the exact reviewed rotating ACL: %w",err)
 }
 return nil
}

// InspectOriginalOrRotatingSpoolACL reopens the live kernel ACL and compares
// it with the unmodified source seed. ONLY the configured spool caller uses
// this function; other native custody ACL hashes remain immutable.
func InspectOriginalOrRotatingSpoolACL(path,writerSID,originalHash string)(CustodyACLWitness,string,error){
 w,digest,err:=inspectCustodyACLWitness(path)
 if err!=nil{return CustodyACLWitness{},"",err}
 if err:=ValidateOriginalOrRotatingSpoolACL(w,writerSID,originalHash,digest);err!=nil{
  return CustodyACLWitness{},"",err
 }
 return w,digest,nil
}

// The validation function is deliberately strict. It never permits a SID
// merely because it resolves to a friendly display name.
func isOwnedCustodyACL(w CustodyACLWitness,writerSID string)bool{
 return ValidateExclusiveCustodyACL(w,strings.TrimSpace(writerSID))==nil
}

// CurrentWriterTokenSID is the exact primary Windows service identity, not
// a configured account name or a current impersonated thread token. The
// native protected custody ACL must explicitly allow this SID.
func CurrentWriterTokenSID()(string,error){
 token:=windows.GetCurrentProcessToken()
 user,err:=token.GetTokenUser()
 if err!=nil||user==nil||user.User.Sid==nil{
  return "",errors.New("FI source writer primary Windows token SID unavailable")
 }
 return user.User.Sid.String(),nil
}
