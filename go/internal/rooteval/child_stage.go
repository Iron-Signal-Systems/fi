// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package rooteval

import (
    "bufio"
    "errors"
    "io"
    "os"
)

// ChildStage is private, bounded-buffer staging for one directory enumeration.
// A discovery worker writes it, then seals it and hands ownership to the
// publisher. It has no recovery authority until the parent task's evidence
// and appended queue bytes are committed together. Memory stays bounded even
// for very large directories; no per-child writes to the shared task journal.
type ChildStage struct{
    file *os.File
    buffer *bufio.Writer
    size int64
    sealed bool
}

func NewChildStage(dir string)(*ChildStage,error){
    f,err:=os.CreateTemp(dir,".children-*.tmp")
    if err!=nil{return nil,err}
    return &ChildStage{file:f,buffer:bufio.NewWriterSize(f,64*1024)},nil
}
func (s *ChildStage) Append(path string)error{
    if s==nil||s.file==nil||s.sealed{return errors.New("baseline child stage is not writable")}
    encoded,err:=encodeTask(path)
    if err!=nil{return err}
    n,err:=s.buffer.Write(encoded)
    if err!=nil{return err}
    if n!=len(encoded){return io.ErrShortWrite}
    s.size+=int64(n)
    return nil
}
func (s *ChildStage) Seal()error{
    if s==nil||s.file==nil||s.sealed{return errors.New("invalid baseline child stage seal")}
    if err:=s.buffer.Flush();err!=nil{return err}
    s.sealed=true
    return nil
}
func (s *ChildStage) Close()error{
    if s==nil||s.file==nil{return nil}
    name:=s.file.Name()
    err:=s.file.Close()
    s.file=nil
    return errors.Join(err,os.Remove(name))
}

// AppendChildStage runs only after the parent evidence and any explicit
// directory coverage gap have been accepted by the writer. No child becomes
// dispatchable until this complete append succeeds and the owner exposes it.
// Recovery truncates the uncommitted suffix and re-enumerates pending parents.
func (j *Journal) AppendChildStage(s *ChildStage)error{
    if j==nil||j.queue==nil||s==nil||s.file==nil||!s.sealed{
        return errors.New("baseline child stage is not sealed")
    }
    if s.size==0{return nil}
    info,err:=s.file.Stat()
    if err!=nil{return err}
    if !info.Mode().IsRegular()||info.Size()!=s.size{return errors.New("baseline child stage size changed")}
    n,err:=io.CopyBuffer(io.NewOffsetWriter(j.queue,j.pendingTail),
        io.NewSectionReader(s.file,0,s.size),make([]byte,64*1024))
    if err!=nil{return err}
    if n!=s.size{return io.ErrShortWrite}
    j.pendingTail+=n
    return nil
}
