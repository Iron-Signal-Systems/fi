// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package securitycapture

import (
	"github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	version = "fi-security-capture/1"
	// Raw segment bound, independent of the native 32-handle read.
	MaxEvents = 512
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

// Store is a single-owner raw capture queue, with independent read access
// for a future processing lane. The immutable segment is the bookmark
// commit: no separate mutable cursor can get ahead of retained XML.
// This initial implementation deliberately has no pruning authority.
type Store struct {
	mu sync.Mutex
	dir string
	anchor Anchor
	maxBytes uint64
	bounded bool
	cursor Cursor
	initial Cursor
	poisoned bool
	capacity *capturecapacity.Authority
	compress bool
	retainedBytes uint64
	retentionMu sync.Mutex
	floor *retentionFloor
	floorBytes uint64
	cleanupBytes uint64
	cleanupSHA string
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

func segmentName(seq uint64)string{return fmt.Sprintf("segment-%020d.json",seq)}

func readBounded(path string, limit int64)([]byte,error){
	info,err:=os.Lstat(path)
	if err!=nil{return nil,err}
	if !info.Mode().IsRegular()||info.Size()<=0||info.Size()>limit{return nil,ErrCorrupt}
	f,err:=os.Open(path)
	if err!=nil{return nil,err}
	defer f.Close()
	actual,err:=f.Stat()
	if err!=nil||!os.SameFile(info,actual){return nil,ErrCorrupt}
	raw,err:=io.ReadAll(io.LimitReader(f,limit+1))
	if err!=nil{return nil,err}
	if int64(len(raw))!=info.Size()||int64(len(raw))>limit{return nil,ErrCorrupt}
	return raw,nil
}

func strictJSON(raw []byte,v any)error{
	d:=json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err:=d.Decode(v);err!=nil{return err}
	if err:=d.Decode(new(any));err!=io.EOF{return ErrCorrupt}
	return nil
}

// Open requires the caller to have already established native path identity,
// private ACLs, exclusive service ownership, and bootstrap authorization.
// A missing anchor in a nonempty directory is rejected. Existing evidence
// must match the explicit source anchor; no automatic reset or rebase.
func Open(dir string, anchor Anchor, maxBytes uint64)(*Store,error){
	return open(dir,anchor,maxBytes,true,false)
}

// OpenExisting never creates a replacement anchor, even if the custody
// directory is empty. Only the explicitly approved fresh installer can
// establish the original source boundary.
func OpenExisting(dir string,anchor Anchor,maxBytes uint64)(*Store,error){
	return open(dir,anchor,maxBytes,false,false)
}

// OpenExistingCompressed retains exact original JSON bytes in losslessly
// compressed immutable segments when doing so saves space. It never prunes
// source material and does not change the bookmark/hash-chain contract.
func OpenExistingCompressed(dir string,anchor Anchor,maxBytes uint64)(*Store,error){
	return open(dir,anchor,maxBytes,false,true)
}

func open(dir string,anchor Anchor,maxBytes uint64,allowBootstrap,compress bool)(*Store,error){
 return openWithWorkingCleanup(dir,anchor,maxBytes,allowBootstrap,compress,nil,false)
}
func openWithWorkingCleanup(dir string,anchor Anchor,maxBytes uint64,allowBootstrap,compress bool,cleanup *WorkingCleanup,bounded bool)(*Store,error){
	if dir==""||maxBytes==0{return nil,errors.New("Security capture requires directory and byte capacity")}
	if err:=validateAnchor(anchor);err!=nil{return nil,err}
	if allowBootstrap{
		if err:=os.MkdirAll(dir,0700);err!=nil{return nil,err}
	}
	info,err:=os.Lstat(dir)
	if err!=nil{return nil,err}
	if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return nil,ErrCorrupt}
	anchorPath:=filepath.Join(dir,"anchor.json")
	raw,err:=readBounded(anchorPath,2*MaxEventBytes)
	if errors.Is(err,os.ErrNotExist){
		if !allowBootstrap{return nil,fmt.Errorf("Security original anchor absent: %w",err)}
		entries,e:=os.ReadDir(dir)
		if e!=nil{return nil,e}
		if len(entries)!=0{return nil,fmt.Errorf("%w: missing Security anchor in nonempty queue",ErrCorrupt)}
		raw,err=json.Marshal(anchor)
		if err!=nil{return nil,err}
		if uint64(len(raw))>maxBytes{return nil,ErrCapacity}
		if err:=writeNew(anchorPath,raw);err!=nil{return nil,err}
	}else if err!=nil{return nil,err}
	var existing Anchor
	if err:=strictJSON(raw,&existing);err!=nil||existing!=anchor{return nil,fmt.Errorf("%w: Security anchor mismatch",ErrCorrupt)}
	c:=Cursor{BookmarkXML:anchor.BookmarkXML,SHA256:digest(raw),Bytes:uint64(len(raw))}
	if anchor.BookmarkXML!=""{c.RecordID,err=bookmarkID(anchor.BookmarkXML);if err!=nil{return nil,err}}
	initial:=c
	retained:=c.Bytes
	floor,floorBytes,err:=loadRetentionFloor(dir,initial)
	if err!=nil{return nil,err}
	if bounded{
	 if floor!=nil{return nil,ErrCorrupt}
	 if cleanup!=nil{
	  if err:=cleanup.validate(initial);err!=nil{return nil,err}
	  if err:=cleanup.requireAbsent(dir);err!=nil{return nil,err}
	  floor=&cleanup.Floor
	  c=floor.After
	 }
	}else if floor!=nil{
		if err:=cleanupRetiredFiles(dir,*floor,nil);err!=nil{return nil,err}
		c=floor.After
		if floorBytes>^uint64(0)-retained{return nil,ErrCapacity}
		retained+=floorBytes
	}
	if !bounded&&retained>maxBytes{return nil,ErrCapacity}
	entries,err:=os.ReadDir(dir)
	if err!=nil{return nil,err}
	for _,e:=range entries{
		if e.Name()=="anchor.json"||e.Name()==securityRetentionFloorName{continue}
		// A crash before atomic commit can leave an uncommitted temporary
		// file. Never adopt it or silently remove it; include in capacity.
		if strings.HasPrefix(e.Name(),".security-capture-")&&strings.HasSuffix(e.Name(),".tmp"){
			info,err:=e.Info()
			if err!=nil||!info.Mode().IsRegular(){return nil,ErrCorrupt}
			if info.Size()<0||uint64(info.Size())>^uint64(0)-retained||!bounded&&uint64(info.Size())>maxBytes-retained{return nil,ErrCapacity}
			retained+=uint64(info.Size())
			continue
		}
		expected:=segmentName(c.Sequence+1)
		if e.Name()!=expected&&e.Name()!=expected+".gz"{return nil,fmt.Errorf("%w: unexpected capture object %q",ErrCorrupt,e.Name())}
		raw,stored,err:=readStoredSegment(dir,c.Sequence+1)
		if err!=nil{return nil,err}
		if stored>^uint64(0)-retained||!bounded&&stored>maxBytes-retained{return nil,ErrCapacity}
		retained+=stored
		var seg Segment
		if err:=strictJSON(raw,&seg);err!=nil{return nil,fmt.Errorf("%w: %v",ErrCorrupt,err)}
		next,err:=advance(c,seg,uint64(len(raw)))
		if err!=nil{return nil,err}
		c=next
	}
	if !bounded&&retained>maxBytes{return nil,ErrCapacity}
	s:=&Store{dir:dir,anchor:anchor,maxBytes:maxBytes,bounded:bounded,cursor:c,initial:initial,compress:compress,retainedBytes:retained,floor:floor,floorBytes:floorBytes}
	if cleanup!=nil{s.cleanupBytes=cleanup.RemovedBytes;s.cleanupSHA=cleanup.SHA256}
	return s,nil
}

func advance(c Cursor, s Segment, size uint64)(Cursor,error){
	if c.Sequence==^uint64(0)||s.Version!=version||s.Sequence!=c.Sequence+1||s.PreviousSHA256!=c.SHA256{
		return Cursor{},fmt.Errorf("%w: Security segment chain",ErrCorrupt)
	}
	want,err:=segmentDigest(s)
	if err!=nil||want!=s.SHA256{return Cursor{},fmt.Errorf("%w: Security segment digest",ErrCorrupt)}
	id,err:=validateBatch(s.Batch,c.RecordID)
	if err!=nil{return Cursor{},fmt.Errorf("%w: %v",ErrCorrupt,err)}
	return advanceValidated(c,s,size,id)
}

// Shared arithmetic after the raw chain and exact event identities have
// already been established, either by construction or by read verification.
func advanceValidated(c Cursor,s Segment,size,id uint64)(Cursor,error){
	if size>^uint64(0)-c.Bytes||uint64(len(s.Batch.Events))>^uint64(0)-c.Records{return Cursor{},ErrCorrupt}
	return Cursor{s.Sequence,s.Batch.BookmarkXML,id,s.SHA256,c.Bytes+size,c.Records+uint64(len(s.Batch.Events))},nil
}

func (s *Store) Cursor()Cursor{s.mu.Lock();defer s.mu.Unlock();return s.cursor}

// RetainedBytes is the on-disk capacity charge; Cursor.Bytes remains the
// cumulative original canonical segment bytes, independent of encoding.
func(s *Store)RetainedBytes()uint64{s.mu.Lock();defer s.mu.Unlock();return s.retainedBytes}

// SetCapacityAuthority attaches the admitted raw-root capability after
// exclusive startup reconciliation, before the subscription starts.
func(s *Store) SetCapacityAuthority(a capturecapacity.Authority)error{
 s.mu.Lock();defer s.mu.Unlock()
 if !a.Valid()||s.capacity!=nil||s.poisoned{return capturecapacity.ErrAuthority}
 s.capacity=&a
 return nil
}

type preparedAppend struct{
 before,next Cursor
 name string
 stored []byte
}

func (s *Store) prepareAppendLocked(batch Batch)(preparedAppend,error){
	if s.poisoned{return preparedAppend{},errors.New("Security capture requires restart after ambiguous commit")}
	id,err:=validateBatch(batch,s.cursor.RecordID)
	if err!=nil{return preparedAppend{},err}
	if s.cursor.Sequence==^uint64(0){return preparedAppend{},ErrCapacity}
	seg:=Segment{Version:version,Sequence:s.cursor.Sequence+1,PreviousSHA256:s.cursor.SHA256,Batch:batch}
	seg.SHA256,err=segmentDigest(seg)
	if err!=nil{return preparedAppend{},err}
	raw,err:=json.Marshal(seg)
	if err!=nil{return preparedAppend{},err}
	size:=uint64(len(raw))
	if size>MaxSegmentBytes{return preparedAppend{},ErrCapacity}
	next,err:=advanceValidated(s.cursor,seg,size,id)
	if err!=nil{return preparedAppend{},err}
	name,stored,err:=encodeStoredSegment(seg.Sequence,raw,s.compress)
	if err!=nil{return preparedAppend{},err}
 return preparedAppend{before:s.cursor,next:next,name:name,stored:stored},nil
}

// PrepareAppend retains only one encoded immutable segment for the owning
// capture callback. A denied reservation performs no durable mutation.
// The callback may retry after releasing all locks. Reject stale or reused
// preparations rather than allowing an old bookmark to move the cursor.
func (s *Store) PrepareAppend(batch Batch)(func()error,error){
 s.mu.Lock()
 p,err:=s.prepareAppendLocked(batch)
 s.mu.Unlock()
 if err!=nil{return nil,err}
 return func()error{
  s.mu.Lock()
  defer s.mu.Unlock()
  return s.commitAppendLocked(p)
 },nil
}

func (s *Store) Append(batch Batch)error{
 s.mu.Lock()
 defer s.mu.Unlock()
 p,err:=s.prepareAppendLocked(batch)
 if err!=nil{return err}
 return s.commitAppendLocked(p)
}

func (s *Store) commitAppendLocked(p preparedAppend)error{
 if s.poisoned{return errors.New("Security capture requires restart after ambiguous commit")}
 if s.cursor!=p.before{return errors.New("Security prepared capture cursor changed")}
	charge:=uint64(len(p.stored))
	// In installed bounded mode the authenticated broker owns the only
	// working capacity decision. Local occupancy is diagnostic and can
	// lag verified broker retirement. It must not veto a valid reservation
	// or prevent opening a full queue for read-only processing.
	if s.bounded&&s.capacity==nil{return capturecapacity.ErrAuthority}
	if charge>^uint64(0)-s.retainedBytes{return ErrCorrupt}
	if !s.bounded&&(s.retainedBytes>s.maxBytes||charge>s.maxBytes-s.retainedBytes){return ErrCapacity}
	var finish func(uint64)error
	var err error
	if s.capacity!=nil{
		// Compression is in memory. The temporary object becomes the final
		// object through same-directory promotion, not a second data copy.
		finish,err=s.capacity.Begin(charge)
		if err!=nil{if errors.Is(err,capturecapacity.ErrAuthority){s.poisoned=true};return err}
	}
	fail:=func(err error)error{
		s.poisoned=true
		if s.capacity!=nil{return s.capacity.Fail(err)}
		return err
	}
	if err:=writeNew(filepath.Join(s.dir,p.name),p.stored);err!=nil{return fail(err)}
	if finish!=nil{
		if err:=finish(charge);err!=nil{return fail(err)}
	}
	s.cursor=p.next
	s.retainedBytes+=charge
	return nil
}


func writeNew(path string, raw []byte)(retErr error){
	f,err:=os.CreateTemp(filepath.Dir(path),".security-capture-*.tmp")
	if err!=nil{return err}
	defer func(){_ =f.Close();_ =os.Remove(f.Name())}()
	if err:=f.Chmod(0600);err!=nil{return err}
	if _,err:=f.Write(raw);err!=nil{return err}
	if err:=f.Sync();err!=nil{return err}
	if err:=f.Close();err!=nil{return err}
	return commitNew(f.Name(),path)
}

// InitialCursor is the immutable starting boundary. The independent
// processing owner must persist its own cursor only after verified release.
func (s *Store) InitialCursor() Cursor {
	return s.initial
}

// ReadNext returns the next committed raw segment without advancing either
// cursor. Capture holds its mutex only for the snapshot; immutable segment
// reads, decoding and validation do not hold the capture lock.
func (s *Store) ReadNext(previous Cursor) (Segment, Cursor, bool, error) {
	return s.readNext(previous,false)
}

// verifiedPrevious is private to an ordered reader which obtained the
// exact cursor from this store on its immediately preceding successful
// read. Arbitrary caller-supplied cursors always use full verification.
func (s *Store) readNext(previous Cursor,verifiedPrevious bool) (Segment, Cursor, bool, error) {
	s.mu.Lock()
	high,floor:=s.cursor,s.floor
	s.mu.Unlock()
	if floor!=nil&&previous.Sequence<floor.After.Sequence{
		return Segment{},previous,false,fmt.Errorf("%w: processing cursor precedes retired Security source",ErrCorrupt)
	}
	if previous.Sequence>high.Sequence {
		return Segment{},previous,false,fmt.Errorf("%w: processing cursor beyond capture",ErrCorrupt)
	}
	if floor!=nil&&previous.Sequence==floor.After.Sequence{
		if previous!=floor.After{return Segment{},previous,false,fmt.Errorf("%w: Security retention boundary differs",ErrCorrupt)}
	} else if previous.Sequence==0 {
		if previous!=s.initial{return Segment{},previous,false,fmt.Errorf("%w: processing anchor differs",ErrCorrupt)}
	} else if !verifiedPrevious {
		raw,_,err:=readStoredSegment(s.dir,previous.Sequence)
		if err!=nil{return Segment{},previous,false,err}
		var p Segment
		if err:=strictJSON(raw,&p);err!=nil{return Segment{},previous,false,err}
		hash,err:=segmentDigest(p)
		id,idErr:=bookmarkID(p.Batch.BookmarkXML)
		if err!=nil||idErr!=nil||p.Version!=version||p.Sequence!=previous.Sequence||
			hash!=p.SHA256||hash!=previous.SHA256||id!=previous.RecordID||p.Batch.BookmarkXML!=previous.BookmarkXML {
			return Segment{},previous,false,fmt.Errorf("%w: processing cursor identity differs",ErrCorrupt)
		}
	}
	if previous.Sequence==high.Sequence{
		if previous!=high{return Segment{},previous,false,fmt.Errorf("%w: processing cursor differs from capture head",ErrCorrupt)}
		return Segment{},previous,false,nil
	}
	raw,_,err:=readStoredSegment(s.dir,previous.Sequence+1)
	if err!=nil{return Segment{},previous,false,err}
	var segment Segment
	if err:=strictJSON(raw,&segment);err!=nil{return Segment{},previous,false,err}
	next,err:=advance(previous,segment,uint64(len(raw)))
	if err!=nil{return Segment{},previous,false,err}
	return segment,next,true,nil
}
