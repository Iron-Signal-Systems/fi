//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package recordingest

import (
    "errors"
    "strconv"
    "strings"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

// Canonical reparse tags and flags may be hexadecimal. Hash the exact
// numeric meaning of the signed value, independently of A's SQL row.
func asa1FileReparseNumber(s string)(*string,error){
    if s==""{return nil,nil}
    base:=10
    if strings.HasPrefix(s,"0x")||strings.HasPrefix(s,"0X"){base=16;s=s[2:]}
    n,err:=strconv.ParseUint(s,base,32)
    if err!=nil{return nil,err}
    return asa1FilePresent(strconv.FormatUint(n,10)),nil
}
func(a *asa1FileChildAccumulator)addSecurity(ordinal int64,kind string,p *validatedSourceFileObservation)error{
    if p==nil||p.descriptors==nil{return errors.New("ASA-1 B File security: missing validated original")}
    v,d:=p.observation,p.descriptors
    r:=v.Reparse
    tag,err:=asa1FileReparseNumber(r.Tag);if err!=nil{return err}
    flags,err:=asa1FileReparseNumber(r.SymbolicLinkFlags);if err!=nil{return err}
    // Raw reparse and ACE strings are already canonical base64url. SQL
    // encodes committed bytes to that form; do not decode signed bytes again.
    a.row(asa1FileReparseChild,ordinal,kind,0,
        asa1FilePresent(string(r.State)),asa1FilePresent(string(r.DataState)),asa1FilePresent(string(r.DataFormat)),
        tag,asa1FileOptional(r.TagName),asa1FileOptional(r.RawBufferBase64URL),asa1FileOptional(r.SubstituteNameUTF16LEBase64URL),
        asa1FileOptional(r.PrintNameUTF16LEBase64URL),flags,asa1FileOptional(r.ReasonCode))
    s:=v.Security
    a.row(asa1FileDACLChild,ordinal,kind,0,
        asa1FilePresent(string(s.State)),asa1FilePresent(string(s.DataFormat)),asa1FileBinary(d.DACL),
        asa1FileOptional(s.Revision),asa1FileOptional(s.Control),asa1FileOptional(s.OwnerSID),asa1FileOptional(s.PrimaryGroupSID),
        asa1FileOptional(string(s.DACL.State)),asa1FileOptional(s.DACL.Revision),asa1FileOptional(s.DACL.Size),asa1FileOptional(s.ReasonCode))
    q:=v.SACL
    a.row(asa1FileSACLChild,ordinal,kind,0,
        asa1FilePresent(string(q.State)),asa1FilePresent(string(q.DataFormat)),asa1FileBinary(d.SACL),
        asa1FileOptional(q.Revision),asa1FileOptional(q.Control),asa1FileOptional(string(q.ACL.State)),
        asa1FileOptional(q.ACL.Revision),asa1FileOptional(q.ACL.Size),asa1FileOptional(q.ReasonCode))
    for _,set:=range []struct{family int; aces []records.ACEObservation}{
        {asa1FileAccessACEChild,s.DACL.ACEs},{asa1FileAuditACEChild,q.ACL.ACEs},
    }{
        for i,x:=range set.aces{
            if x.Index!=strconv.Itoa(i)||x.RawBase64URL==""{return errors.New("ASA-1 B File security: invalid original ACE order")}
            // Database ACE ordinals start at zero; the common proof vector
            // uses one-based positions on both sides of the commitment.
            a.row(set.family,ordinal,kind,int64(i+1),asa1FilePresent(x.Type),asa1FilePresent(x.TypeName),
                asa1FilePresent(x.Flags),asa1FilePresent(x.Size),asa1FilePresent(x.RawBase64URL),
                asa1FileOptional(x.Mask),asa1FileOptional(x.ObjectFlags),asa1FileOptional(x.ObjectTypeGUID),
                asa1FileOptional(x.InheritedObjectTypeGUID),asa1FileOptional(x.SID))
        }
    }
    return nil
}

// PostgreSQL's base64 encoder inserts linefeeds and padding. Translate
// to canonical unpadded URL alphabet, preserving SQL NULL versus empty.
const asa1FileReparseSQL=`
SELECT sr.record_ordinal::bigint,sr.record_kind,0::bigint,
 r.state,r.data_state,r.data_format,r.tag::text,r.tag_name,
 translate(encode(r.raw_buffer,'base64'),'+/='||chr(10)||chr(13),'-_'),
 translate(encode(r.substitute_name_utf16le,'base64'),'+/='||chr(10)||chr(13),'-_'),
 translate(encode(r.print_name_utf16le,'base64'),'+/='||chr(10)||chr(13),'-_'),
 r.symbolic_link_flags::text,r.reason_code
FROM fi.source_record sr JOIN fi.reparse_observation r USING(source_record_id)
WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal
`
const asa1FileDACLSQL=`
SELECT sr.record_ordinal::bigint,sr.record_kind,0::bigint,
 s.state,s.data_format,encode(s.raw_descriptor,'hex'),s.revision::text,s.control::text,
 s.owner_sid,s.primary_group_sid,s.acl_state,s.acl_revision::text,s.acl_size::text,s.reason_code
FROM fi.source_record sr JOIN fi.security_observation s USING(source_record_id)
WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal
`
const asa1FileSACLSQL=`
SELECT sr.record_ordinal::bigint,sr.record_kind,0::bigint,
 s.state,s.data_format,encode(s.raw_descriptor,'hex'),s.revision::text,s.control::text,
 s.acl_state,s.acl_revision::text,s.acl_size::text,s.reason_code
FROM fi.source_record sr JOIN fi.sacl_observation s USING(source_record_id)
WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal
`
const asa1FileACEFieldsSQL=`
SELECT sr.record_ordinal::bigint,sr.record_kind,a.ace_ordinal::bigint+1,
 a.ace_type::text,a.type_name,a.flags::text,a.ace_size::text,
 translate(encode(a.raw_ace,'base64'),'+/='||chr(10)||chr(13),'-_'),
 a.access_mask::text,a.object_flags::text,a.object_type_guid::text,a.inherited_object_type_guid::text,a.sid
FROM fi.source_record sr JOIN `
const asa1FileACEOrderSQL=` a USING(source_record_id)
WHERE sr.source_batch_id=$1 ORDER BY sr.record_ordinal,a.ace_ordinal`
const asa1FileAccessACESQL=asa1FileACEFieldsSQL+"fi.security_ace"+asa1FileACEOrderSQL
const asa1FileAuditACESQL=asa1FileACEFieldsSQL+"fi.sacl_ace"+asa1FileACEOrderSQL
