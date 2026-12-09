//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package recordingest

import(
    "errors"
    "strconv"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

// Preserve binary values using the canonical signed base64url already
// present in the typed source. B reconstructs that encoding from SQL.
func(a *asa1SupportAccumulator)addPrincipalShare(r rollingPreparedRecord)error{
    p,o,b:=asa1FilePresent,asa1FileOptional,asa1SupportBool
    timestamp:=func(s string)(*string,error){
        t,err:=time.Parse(time.RFC3339Nano,s)
        if err!=nil{return nil,err};return p(strconv.FormatInt(t.UnixMicro(),10)),nil
    }
    u:=func(s string)(*string,error){return asa1SupportUint(s,32,true)}
    switch r.source.Record.RecordKind{
    case "DirectoryPrincipalSnapshot":
        v,ok:=r.source.privateASA1Support.(*records.DirectoryPrincipalSnapshot)
        if !ok||v==nil{return errors.New("ASA-1 B directory: missing validated original")}
        at,err:=timestamp(v.ObservedAt);if err!=nil{return err}
        a.row(asa1SupportDirectory,r,0,at,p(v.CollectionMethod),p(v.DomainDNSName),p(v.ServerDNSName),p(v.NamingContext))
        for i,s:=range v.RequestedSIDs{a.row(asa1SupportDirectoryRequested,r,int64(i+1),p(s))}
        var classIndex int64
        for i,x:=range v.Principals{
            uac,err:=u(x.UserAccountControlRaw);if err!=nil{return err}
            group,err:=u(x.PrimaryGroupIDRaw);if err!=nil{return err}
            var disabled *string
            if x.AccountDisabled!=nil{disabled=b(*x.AccountDisabled)}
            a.row(asa1SupportDirectoryPrincipal,r,int64(i+1),p(x.SID),p(x.SIDRawBase64URL),p(x.ObjectGUID),p(x.ObjectGUIDRawBase64URL),p(x.DistinguishedName),o(x.SAMAccountName),o(x.UserPrincipalName),uac,disabled,group)
            for j,c:=range x.ObjectClasses{
                classIndex++
                a.row(asa1SupportDirectoryClass,r,classIndex,p(strconv.Itoa(i+1)),p(strconv.Itoa(j+1)),p(c))
            }
        }
        for i,x:=range v.Memberships{a.row(asa1SupportDirectoryMembership,r,int64(i+1),p(x.MemberSID),p(x.GroupSID),p(string(x.Source)))}
        for i,s:=range v.NotFoundSIDs{a.row(asa1SupportDirectoryNotFound,r,int64(i+1),p(s))}
    case "LocalPrincipalSnapshot":
        v,ok:=r.source.privateASA1Support.(*records.LocalPrincipalSnapshot)
        if !ok||v==nil{return errors.New("ASA-1 B local principals: missing validated original")}
        at,err:=timestamp(v.ObservedAt);if err!=nil{return err}
        a.row(asa1SupportLocal,r,0,at,p(v.CollectionMethod),p(v.ComputerName))
        for i,x:=range v.Users{
            flags,err:=asa1SupportUint(x.FlagsRaw,32,false);if err!=nil{return err}
            a.row(asa1SupportLocalUser,r,int64(i+1),p(x.SID),p(x.SIDRawBase64URL),p(x.NameDisplay),p(x.NameUTF16LEBase64URL),o(x.FullNameDisplay),o(x.FullNameUTF16LEBase64URL),o(x.CommentDisplay),o(x.CommentUTF16LEBase64URL),flags,b(x.AccountDisabled),b(x.AccountLocked))
        }
        for i,x:=range v.Groups{
            a.row(asa1SupportLocalGroup,r,int64(i+1),p(x.SID),p(x.SIDRawBase64URL),o(x.AccountDomain),p(x.NameDisplay),p(x.NameUTF16LEBase64URL),o(x.CommentDisplay),o(x.CommentUTF16LEBase64URL),p(x.MembershipState),o(x.MembershipReasonCode),o(x.MembershipDetail))
        }
        for i,x:=range v.Memberships{
            use,err:=asa1SupportUint(x.SIDNameUseRaw,32,false);if err!=nil{return err}
            a.row(asa1SupportLocalMembership,r,int64(i+1),p(x.GroupSID),p(x.MemberSID),p(x.MemberSIDRawBase64URL),o(x.MemberDomainAndNameDisplay),o(x.MemberDomainAndNameUTF16LEBase64URL),use,p(x.SIDNameUseName))
        }
    case "SMBShareSnapshot":
        v,ok:=r.source.privateASA1Support.(*records.SMBShareSnapshot)
        if !ok||v==nil{return errors.New("ASA-1 B SMB: missing validated original")}
        at,err:=timestamp(v.ObservedAt);if err!=nil{return err}
        a.row(asa1SupportSMB,r,0,at,p(string(v.CollectionMethod)))
        var aceIndex int64
        for i,x:=range v.Shares{
            s:=x.Security
            a.row(asa1SupportSMBShare,r,int64(i+1),p(x.NameDisplay),p(x.NameUTF16LEBase64URL),p(x.TypeRaw),p(string(x.TypeName)),b(x.Special),b(x.Temporary),o(x.RemarkDisplay),o(x.RemarkUTF16LEBase64URL),o(x.LocalPathDisplay),o(x.LocalPathUTF16LEBase64URL),p(x.PermissionsRaw),p(x.MaxUsesRaw),p(x.CurrentUses),p(string(s.State)),p(string(s.DataFormat)),o(s.RawDescriptorBase64URL),o(s.Revision),o(s.Control),o(s.OwnerSID),o(s.PrimaryGroupSID),o(string(s.DACL.State)),o(s.DACL.Revision),o(s.DACL.Size),o(s.ReasonCode))
            for j,x:=range s.DACL.ACEs{
                if x.Index!=strconv.Itoa(j){return errors.New("ASA-1 B SMB: wrong ACE order")}
                aceIndex++
                a.row(asa1SupportSMBACE,r,aceIndex,p(strconv.Itoa(i+1)),p(x.Index),p(x.Type),p(x.TypeName),p(x.Flags),p(x.Size),p(x.RawBase64URL),o(x.Mask),o(x.ObjectFlags),o(x.ObjectTypeGUID),o(x.InheritedObjectTypeGUID),o(x.SID))
            }
        }
    default:return errors.New("ASA-1 B principals/share: unexpected source kind")
    }
    return nil
}
