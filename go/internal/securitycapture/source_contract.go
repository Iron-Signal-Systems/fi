// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
// Portable original Security capture contract, kept byte-compatible with
// windows-usn. No local capture, storage mutation or Windows dependencies.
package securitycapture

import(
 "bytes"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "encoding/xml"
 "errors"
 "fmt"
 "io"
 "strconv"
 "strings"
 "time"
)

const (
	version = "fi-security-capture/1"
	MaxEvents = 32
	MaxEventBytes = 1024 * 1024
	// JSON escaping can expand source XML. Bound both the raw record and
	// the serialized object independently before accepting custody.
	MaxSegmentBytes = 64 * 1024 * 1024
)

var ErrCapacity = errors.New("Security capture capacity exhausted; durable bookmark unchanged")
var ErrCorrupt = errors.New("Security capture custody corrupt")

type Event struct {
	RawXML string `json:"raw_xml"`
	CapturedUTC time.Time `json:"captured_utc"`
}

type Batch struct {
	Events []Event `json:"events"`
	BookmarkXML string `json:"bookmark_xml"`
}

type Anchor struct {
	Version string `json:"version"`
	SourceID string `json:"source_id"`
	BookmarkXML string `json:"bookmark_xml"`
	ExplicitOldest bool `json:"explicit_oldest"`
}

type Segment struct {
	Version string `json:"version"`
	Sequence uint64 `json:"sequence"`
	PreviousSHA256 string `json:"previous_sha256"`
	Batch Batch `json:"batch"`
	SHA256 string `json:"sha256"`
}

type Cursor struct {
	Sequence uint64
	BookmarkXML string
	RecordID uint64
	SHA256 string
	Bytes uint64
	Records uint64
}

func NewAnchor(sourceID, bookmark string, explicitOldest bool) Anchor {
	return Anchor{version,sourceID,bookmark,explicitOldest}
}

func validateAnchor(a Anchor) error {
	if a.Version!=version||strings.TrimSpace(a.SourceID)==""||len(a.SourceID)>1024||
		(a.BookmarkXML=="")!=a.ExplicitOldest {
		return errors.New("invalid Security capture bootstrap authority")
	}
	if a.BookmarkXML!=""{_,err:=bookmarkID(a.BookmarkXML);return err}
	return nil
}

func bookmarkID(raw string)(uint64,error){
	if raw==""||len(raw)>MaxEventBytes{return 0,errors.New("invalid Security bookmark size")}
	var b struct{
		XMLName xml.Name `xml:"BookmarkList"`
		Entries []struct{
			Channel string `xml:"Channel,attr"`
			RecordID string `xml:"RecordId,attr"`
			Current string `xml:"IsCurrent,attr"`
		} `xml:"Bookmark"`
	}
	if err:=xml.Unmarshal([]byte(raw),&b);err!=nil{return 0,err}
	if len(b.Entries)!=1||b.Entries[0].Channel!="Security"||
		!strings.EqualFold(b.Entries[0].Current,"true"){
		return 0,errors.New("bookmark is not exact current Security-channel authority")
	}
	return positiveID(b.Entries[0].RecordID)
}

func positiveID(s string)(uint64,error){
	n,err:=strconv.ParseUint(s,10,64)
	if err!=nil||n==0||strconv.FormatUint(n,10)!=s{return 0,errors.New("invalid Security EventRecordID")}
	return n,nil
}

func eventID(e Event)(uint64,error){
	if e.RawXML==""||len(e.RawXML)>MaxEventBytes||e.CapturedUTC.IsZero(){
		return 0,errors.New("invalid raw Security capture event")
	}
	// Read only the System envelope for identity; downstream workers own
	// complete XML parsing, selection, and evidence validation.
	d:=xml.NewDecoder(strings.NewReader(e.RawXML))
	for{
		token,err:=d.Token()
		if err!=nil{return 0,err}
		start,ok:=token.(xml.StartElement)
		if !ok{continue}
		if start.Name.Local!="Event"{return 0,errors.New("expected Windows Event XML")}
		break
	}
	for{
		token,err:=d.Token()
		if err!=nil{return 0,err}
		start,ok:=token.(xml.StartElement)
		if !ok{if _,end:=token.(xml.EndElement);end{return 0,errors.New("missing Security System envelope")};continue}
		if start.Name.Local!="System"{return 0,errors.New("missing Security System envelope")}
		var system struct{
			Channel string `xml:"Channel"`
			RecordID string `xml:"EventRecordID"`
		}
		if err:=d.DecodeElement(&system,&start);err!=nil{return 0,err}
		if system.Channel!="Security"{return 0,errors.New("non-Security capture event")}
		return positiveID(system.RecordID)
	}
}

func validateBatch(batch Batch, previous uint64)(uint64,error){
	if len(batch.Events)<1||len(batch.Events)>MaxEvents{return 0,errors.New("invalid Security capture batch count")}
	last:=previous
	for _,e:=range batch.Events{
		id,err:=eventID(e)
		if err!=nil{return 0,err}
		if id<=last{return 0,errors.New("Security capture event identity did not advance")}
		last=id
	}
	book,err:=bookmarkID(batch.BookmarkXML)
	if err!=nil{return 0,err}
	if book!=last{return 0,errors.New("Security bookmark does not name final captured event")}
	// Gaps between selected event IDs are allowed here. This is NOT a
	// continuity attestation; the subscription/coverage layer must preserve
	// any strict subscription fault or uncertain unselected interval.
	return last,nil
}

func digest(raw []byte) string {
	s:=sha256.Sum256(raw)
	return hex.EncodeToString(s[:])
}

func segmentDigest(s Segment)(string,error){
	s.SHA256=""
	raw,err:=json.Marshal(s)
	if err!=nil{return "",err}
	return digest(raw),nil
}

func strictJSON(raw []byte,v any)error{
	d:=json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err:=d.Decode(v);err!=nil{return err}
	if err:=d.Decode(new(any));err!=io.EOF{return ErrCorrupt}
	return nil
}

func advance(c Cursor, s Segment, size uint64)(Cursor,error){
	if c.Sequence==^uint64(0)||s.Version!=version||s.Sequence!=c.Sequence+1||s.PreviousSHA256!=c.SHA256{
		return Cursor{},fmt.Errorf("%w: Security segment chain",ErrCorrupt)
	}
	want,err:=segmentDigest(s)
	if err!=nil||want!=s.SHA256{return Cursor{},fmt.Errorf("%w: Security segment digest",ErrCorrupt)}
	id,err:=validateBatch(s.Batch,c.RecordID)
	if err!=nil{return Cursor{},fmt.Errorf("%w: %v",ErrCorrupt,err)}
	if size>^uint64(0)-c.Bytes||uint64(len(s.Batch.Events))>^uint64(0)-c.Records{return Cursor{},ErrCorrupt}
	return Cursor{s.Sequence,s.Batch.BookmarkXML,id,s.SHA256,c.Bytes+size,c.Records+uint64(len(s.Batch.Events))},nil
}

func retentionSHAValid(value string)bool{
 raw,err:=hex.DecodeString(value)
 return err==nil&&len(raw)==32&&strings.ToLower(value)==value
}
func validRetentionCursor(c Cursor)bool{
 if !retentionSHAValid(c.SHA256)||c.Bytes==0{return false}
 if c.Sequence==0&&c.BookmarkXML==""{return c.RecordID==0&&c.Records==0}
 id,err:=bookmarkID(c.BookmarkXML)
 return err==nil&&id==c.RecordID
}
