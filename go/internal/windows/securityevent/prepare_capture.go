// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package securityevent

import (
	"context"
	"errors"

	"github.com/Iron-Signal-Systems/fi/go/internal/adaptivework"
	"github.com/Iron-Signal-Systems/fi/go/internal/records"
	"github.com/Iron-Signal-Systems/fi/go/internal/securitycapture"
)

// PreparedSecuritySegment is not a release proof. It preserves all
// matching and ignored counts; the caller must durably verify its exact
// spool publication before advancing the independent processing cursor.
type PreparedSecuritySegment struct {
	Sequence uint64
	RawSHA256 string
	BookmarkXML string
	SourceMatchingEvents int
	IgnoredEvents int
	Selected []records.WindowsSecurityEventObservation
}

type preparedSecurityEvent struct{
	value records.WindowsSecurityEventObservation
	selected bool
}

func PrepareCapturedSecuritySegment(ctx context.Context,controller *adaptivework.Controller,
	sample adaptivework.Sample,segment securitycapture.Segment,scopes []GovernedScope)(PreparedSecuritySegment,error){
	if segment.Sequence==0||len(segment.SHA256)!=64||segment.Batch.BookmarkXML==""||
		len(segment.Batch.Events)==0||len(segment.Batch.Events)>securitycapture.MaxEvents{
		return PreparedSecuritySegment{},errors.New("invalid captured Security segment")
	}
	// The caller supplies verified, immutable scope aliases for this
	// preparation; resolution and coverage authority are outside workers.
	scopeCopy:=append([]GovernedScope(nil),scopes...)
	values,err:=adaptivework.MapOrdered(ctx,controller,sample,segment.Batch.Events,
		func(ctx context.Context,e securitycapture.Event)(preparedSecurityEvent,error){
			if err:=ctx.Err();err!=nil{return preparedSecurityEvent{},err}
			parsed,err:=ParseEvent(e.RawXML,e.CapturedUTC)
			if err!=nil{return preparedSecurityEvent{},err}
			value,selected:=SelectEvent(parsed,scopeCopy)
			if selected{
				if err:=records.ValidateWindowsSecurityEventObservation(value);err!=nil{return preparedSecurityEvent{},err}
				selected=!configuredSelfRead(ctx,value)
			}
			return preparedSecurityEvent{value,selected},nil
		})
	if err!=nil{return PreparedSecuritySegment{},err}
	out:=PreparedSecuritySegment{Sequence:segment.Sequence,RawSHA256:segment.SHA256,
		BookmarkXML:segment.Batch.BookmarkXML,SourceMatchingEvents:len(values)}
	for _,value:=range values{
		if value.selected{out.Selected=append(out.Selected,value.value)}else{out.IgnoredEvents++}
	}
	return out,nil
}
