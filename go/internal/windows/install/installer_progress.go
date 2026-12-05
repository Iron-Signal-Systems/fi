// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Installer-only operator visibility: no changes to approval or mutation authority.
package install

import (
    "fmt"
    "io"
    "sync"
    "time"
)

type installerProgressStep struct{
    label string
    started time.Time
}
type installerProgress struct{
    mu sync.Mutex
    output io.Writer
    steps []*installerProgressStep
    stop,stopped chan struct{}
}

func optionalInstallerProgress(values []*installerProgress)*installerProgress{
    if len(values)==0{return nil}
    return values[0]
}
func newInstallerProgress(w io.Writer,interval time.Duration)*installerProgress{
    p:=&installerProgress{output:w,stop:make(chan struct{}),stopped:make(chan struct{})}
    go func(){
        defer close(p.stopped)
        ticker:=time.NewTicker(interval)
        defer ticker.Stop()
        for{
            select{
            case <-p.stop:return
            case <-ticker.C:
                p.mu.Lock()
                if n:=len(p.steps);n>0{
                    s:=p.steps[n-1]
                    fmt.Fprintf(p.output,"FI INSTALL WAITING: %s elapsed=%s (operation not yet returned)\n",s.label,time.Since(s.started).Round(time.Second))
                }
                p.mu.Unlock()
            }
        }
    }()
    return p
}
// Serialize heartbeat writes with controller output, including transcripts.
func(p *installerProgress)Write(b []byte)(int,error){
    p.mu.Lock();defer p.mu.Unlock()
    return p.output.Write(b)
}
func(p *installerProgress)begin(label string)func(error){
    if p==nil{return func(error){}}
    p.mu.Lock()
    s:=&installerProgressStep{label:label,started:time.Now()}
    p.steps=append(p.steps,s)
    fmt.Fprintf(p.output,"FI INSTALL START: %s\n",label)
    p.mu.Unlock()
    return func(err error){
        p.mu.Lock();defer p.mu.Unlock()
        for i,item:=range p.steps{
            if item!=s{continue}
            status:="PASS"
            if err!=nil{status="FAIL"}
            fmt.Fprintf(p.output,"FI INSTALL %s: %s elapsed=%s\n",status,label,time.Since(s.started).Round(time.Millisecond))
            p.steps=append(p.steps[:i],p.steps[i+1:]...)
            return
        }
    }
}
func(p *installerProgress)abortActive(){
    if p==nil{return}
    p.mu.Lock();defer p.mu.Unlock()
    for i:=len(p.steps)-1;i>=0;i--{
        s:=p.steps[i]
        fmt.Fprintf(p.output,"FI INSTALL STOPPED: %s elapsed=%s (not verified)\n",s.label,time.Since(s.started).Round(time.Millisecond))
    }
    p.steps=nil
}
func(p *installerProgress)close(){
    if p==nil{return}
    close(p.stop)
    <-p.stopped
    p.abortActive()
}
