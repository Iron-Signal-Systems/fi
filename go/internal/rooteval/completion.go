// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package rooteval

import (
    "errors"
    "fmt"
    "sort"
    "strconv"
    "strings"
)

// ByteRange identifies complete task records, never a source USN range.
// Adjacent completions coalesce, so a long-running early task does not force
// retention of every later observation or task identity in memory.
type ByteRange struct{ Start, End int64 }

func decodeCompletionRanges(encoded string,head,tail int64)([]ByteRange,error){
    if encoded==""{return nil,nil}
    var ranges []ByteRange
    prior:=head
    for _,value:=range strings.Split(encoded,","){
        parts:=strings.Split(value,":")
        if len(parts)!=2{return nil,errors.New("invalid baseline completion range")}
        start,e1:=strconv.ParseInt(parts[0],10,64)
        end,e2:=strconv.ParseInt(parts[1],10,64)
        if e1!=nil||e2!=nil||start<=prior||end<=start||end>tail||
            value!=fmt.Sprintf("%d:%d",start,end){
            return nil,errors.New("invalid or noncanonical baseline completion range")
        }
        ranges=append(ranges,ByteRange{start,end})
        prior=end
    }
    return ranges,nil
}

func encodeCompletionRanges(ranges []ByteRange)string{
    var b strings.Builder
    for i,r:=range ranges{
        if i!=0{b.WriteByte(',')}
        b.WriteString(strconv.FormatInt(r.Start,10))
        b.WriteByte(':')
        b.WriteString(strconv.FormatInt(r.End,10))
    }
    return b.String()
}

// mark merges a single dispatched task range; duplicates and overlap fail
// closed. It returns the newly closed contiguous prefix independently of any
// still-open gaps. Only the single evidence coordinator calls this method.
func (j *Journal) MarkCompleted(start,end int64)error{
    if j==nil||j.queue==nil||start<j.completionHead||end<=start||end>j.pendingTail{
        return errors.New("invalid baseline completion task interval")
    }
    ranges:=j.completed
    i:=sort.Search(len(ranges),func(i int)bool{return ranges[i].End>=start})
    first,last:=i,i
    if i<len(ranges)&&ranges[i].End==start{
        start=ranges[i].Start
        last++
    }
    if last<len(ranges)&&ranges[last].Start<end{
        return errors.New("duplicate or overlapping baseline completion")
    }
    if last<len(ranges)&&ranges[last].Start==end{
        end=ranges[last].End
        last++
    }
    if start==j.completionHead{
        j.completionHead=end
        ranges=append(ranges[:first],ranges[last:]...)
    }else if first<last{
        ranges[first]=ByteRange{start,end}
        ranges=append(ranges[:first+1],ranges[last:]...)
    }else{
        ranges=append(ranges,ByteRange{})
        copy(ranges[first+1:],ranges[first:])
        ranges[first]=ByteRange{start,end}
    }
    j.completed=ranges
    j.pendingCompletions++
    return nil
}

func (j *Journal) CompletionHead()int64{return j.completionHead}

// CommitCompleted is called after the writer has finalized and independently
// verified ALL observations represented by the pending completions. The
// committed queue tail, sparse completions, contiguous head, counts and
// manifest catalog advance in the same atomic progress replacement.
func (j *Journal) CommitCompleted(counts Counters,batches []Batch)error{
    if j==nil{return errors.New("nil baseline completion journal")}
    if counts.Entries!=j.pendingCompletions{return errors.New("baseline completion count does not match marked task intervals")}
    if err:=j.commitThroughRanges(j.completionHead,j.pendingTail,counts,batches,encodeCompletionRanges(j.completed));err!=nil{return err}
    j.pendingCompletions=0
    return nil
}

// Dispatch recovery sees only the immutable initial committed ranges. A
// dispatch cursor moves forward once, skipping already durable completions;
// a later checkpoint never causes duplicate dispatch in the current run.
func (v *DispatchView) SkipCompleted(cursor int64)int64{
    i:=sort.Search(len(v.completed),func(i int)bool{return v.completed[i].End>cursor})
    if i<len(v.completed)&&v.completed[i].Start<=cursor{return v.completed[i].End}
    return cursor
}

func (j *Journal) restoreCompletionRanges()error{
    ranges,err:=decodeCompletionRanges(j.progress.CompletionRanges,j.progress.Head,j.progress.Tail)
    if err!=nil{return err}
    // Endpoints must be exact JSONL record boundaries. Do not skip arbitrary
    // partial bytes from a corrupt or mismatched progress record.
    check:=func(offset int64)error{
        if offset==0||offset==j.queue.floor{return nil}
        var b [1]byte
        if _,err:=j.queue.ReadAt(b[:],offset-1);err!=nil{return err}
        if b[0]!='\n'{return errors.New("baseline completion is not on a task boundary")}
        return nil
    }
    if err:=check(j.progress.Head);err!=nil{return err}
    if err:=check(j.progress.Tail);err!=nil{return err}
    for _,r:=range ranges{
        if err:=check(r.Start);err!=nil{return err}
        if err:=check(r.End);err!=nil{return err}
    }
    j.completionHead=j.progress.Head
    j.completed=ranges
    return nil
}
