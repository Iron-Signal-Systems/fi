// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

// ObservationInput retains the selected original evidence for one group.
// The only archive constructor accepts decoded, authority-admitted archive
// evidence. The caller must perform native custody validation first.
// An archive error must never be treated as absence by the source selector.
type ObservationInput struct{
 Segments []Segment
 archived *ArchivedObservationGroup
}
func NewArchivedObservationInput(group ArchivedObservationGroup)ObservationInput{
 return ObservationInput{Segments:group.Segments,archived:&group}
}
func ReadWorkingObservationInput(dir string,before Cursor)(ObservationInput,error){
 group,err:=ReadCommittedObservationGroup(dir,before)
 return ObservationInput{Segments:group},err
}

// ObservationInputReader is owned by a single observation lane. Retain at
// most the current group, so the same evidence route supplies directory
// history and the private checkpoint. Do not use a stale input after an
// error or after selecting the next interval.
type ObservationInputReader struct{
 Read func(Cursor)(ObservationInput,error)
 current ObservationInput
}
func(r *ObservationInputReader)Next(before Cursor)([]Segment,error){
 if r==nil||r.Read==nil{return nil,ErrConflict}
 r.current=ObservationInput{}
 input,err:=r.Read(before)
 if err!=nil{return nil,err}
 r.current=input
 return input.Segments,nil
}
func(r *ObservationInputReader)AcceptHistory(h *DirectoryHistoryIndex,seg Segment)error{
 if r==nil||h==nil||len(r.current.Segments)==0{return ErrConflict}
 if r.current.archived!=nil{return h.AcceptArchivedSegment(*r.current.archived,seg)}
 return h.AcceptCommittedSegment(seg)
}
