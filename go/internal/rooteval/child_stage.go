// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package rooteval

import (
    "bufio"
    "errors"
    "io"
    "os"
    "math"

    "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
)

const childStageMemoryBytes=64*1024

// ChildStage privately stages a directory's children. Small directories never
// create a staging file. Large directories spill to one buffered file.
// The stream's bounded outstanding-work budget also bounds memory and the
// number of live spill files. Staging is not a recovery acknowledgement.
type ChildStage struct{
    dir string
    memory []byte
    file *os.File
    buffer *bufio.Writer
    size int64
    sealed bool
    closed bool
    capacity *capturecapacity.Authority
    reserved uint64
    settlements []func(uint64)error
}

func NewChildStage(dir string)(*ChildStage,error){
    if dir==""{return nil,errors.New("baseline child stage requires a run directory")}
    return &ChildStage{dir:dir},nil
}

// NewChildStage uses the journal's exact volume-local authority. No
// separate process-wide quota or unaccounted spill fallback.
func(j *Journal) NewChildStage()(*ChildStage,error){
    if j==nil||j.queue==nil{return nil,errors.New("baseline journal not open")}
    s,err:=NewChildStage(j.Dir())
    if err!=nil{return nil,err}
    s.capacity=j.capacity
    return s,nil
}

// One MiB chunks amortize IPC across directory entries. Keep temporary
// allocations reserved until the file is closed and verified absent;
// those reservations never become a caller-supplied reclamation credit.
func(s *ChildStage) reserveSpill(n uint64)error{
    if s.capacity==nil||n<=s.reserved{return nil}
    const unit=uint64(1<<20)
    need:=n-s.reserved
    if need>^uint64(0)-(unit-1){return capturecapacity.ErrAuthority}
    chunk:=(need+unit-1)/unit*unit
    if chunk>^uint64(0)-s.reserved{return capturecapacity.ErrAuthority}
    finish,err:=s.capacity.Begin(chunk)
    if err!=nil{return err}
    s.settlements=append(s.settlements,finish)
    s.reserved+=chunk
    return nil
}

func (s *ChildStage) Append(path string)error{
    if s==nil||s.closed||s.sealed{return errors.New("baseline child stage is not writable")}
    encoded,err:=encodeTask(path)
    if err!=nil{return err}
    if s.size>math.MaxInt64-int64(len(encoded)){return errors.New("baseline child stage byte count overflow")}
    if s.file==nil&&len(encoded)<=childStageMemoryBytes-len(s.memory){
        // Explicitly cap capacity: append growth must not exceed the budget.
        if cap(s.memory)-len(s.memory)<len(encoded){
            capacity:=2*cap(s.memory)
            if capacity<len(s.memory)+len(encoded){capacity=len(s.memory)+len(encoded)}
            if capacity>childStageMemoryBytes{capacity=childStageMemoryBytes}
            next:=make([]byte,len(s.memory),capacity)
            copy(next,s.memory)
            s.memory=next
        }
        s.memory=append(s.memory,encoded...)
        s.size+=int64(len(encoded))
        return nil
    }
    if err:=s.reserveSpill(uint64(s.size)+uint64(len(encoded)));err!=nil{return err}
    if s.file==nil{
        f,err:=os.CreateTemp(s.dir,".children-*.tmp")
        if err!=nil{return failJournalBytes(s.capacity,err)}
        s.file=f
        s.buffer=bufio.NewWriterSize(f,childStageMemoryBytes)
        if _,err:=s.buffer.Write(s.memory);err!=nil{return err}
        s.memory=nil
    }
    n,err:=s.buffer.Write(encoded)
    if err!=nil{return err}
    if n!=len(encoded){return io.ErrShortWrite}
    s.size+=int64(n)
    return nil
}

func (s *ChildStage) Seal()error{
    if s==nil||s.closed||s.sealed{return errors.New("invalid baseline child stage seal")}
    if s.buffer!=nil{
        if err:=s.buffer.Flush();err!=nil{return err}
        s.buffer=nil
    }
    s.sealed=true
    return nil
}

func (s *ChildStage) Close()error{
    if s==nil||s.closed{return nil}
    s.closed=true
    s.memory=nil
    s.buffer=nil
    if s.file!=nil{
        name:=s.file.Name()
        err:=s.file.Close()
        s.file=nil
        err=errors.Join(err,os.Remove(name))
        if err!=nil{return failJournalBytes(s.capacity,err)}
        if _,err:=os.Lstat(name);!errors.Is(err,os.ErrNotExist){return failJournalBytes(s.capacity,errors.Join(err,capturecapacity.ErrAuthority))}
    }
    for _,finish:=range s.settlements{
        if err:=finish(0);err!=nil{return failJournalBytes(s.capacity,err)}
    }
    s.settlements=nil
    s.reserved=0
    return nil
}

// AppendChildStage runs only after the parent evidence and any explicit
// directory coverage gap have been accepted by the writer. No child becomes
// dispatchable until this complete append succeeds and the owner exposes it.
// Recovery truncates the uncommitted suffix and re-enumerates pending parents.
func (j *Journal) AppendChildStage(s *ChildStage)error{
    if j==nil||j.queue==nil||s==nil||s.closed||!s.sealed{
        return errors.New("baseline child stage is not sealed")
    }
    if j.capacity!=s.capacity{return capturecapacity.ErrAuthority}
    if s.size==0{return nil}
    if j.pendingTail>math.MaxInt64-s.size{return errors.New("baseline task queue byte offset overflow")}
    if s.file==nil{
        if int64(len(s.memory))!=s.size{return errors.New("baseline child memory stage size changed")}
        finish,err:=reserveJournalBytes(j.capacity,uint64(s.size))
        if err!=nil{return err}
        n,err:=j.queue.WriteAt(s.memory,j.pendingTail)
        if err!=nil||int64(n)!=s.size{return failJournalBytes(j.capacity,errors.Join(err,io.ErrShortWrite))}
        if err:=finish(uint64(n));err!=nil{return failJournalBytes(j.capacity,err)}
        j.pendingTail+=int64(n)
        return nil
    }
    info,err:=s.file.Stat()
    if err!=nil{return err}
    if !info.Mode().IsRegular()||info.Size()!=s.size{return errors.New("baseline child stage size changed")}
    finish,err:=reserveJournalBytes(j.capacity,uint64(s.size))
    if err!=nil{return err}
    n,err:=io.CopyBuffer(io.NewOffsetWriter(j.queue,j.pendingTail),
        io.NewSectionReader(s.file,0,s.size),make([]byte,childStageMemoryBytes))
    if err!=nil||n!=s.size{return failJournalBytes(j.capacity,errors.Join(err,io.ErrShortWrite))}
    if err:=finish(uint64(n));err!=nil{return failJournalBytes(j.capacity,err)}
    j.pendingTail+=n
    return nil
}
