//go:build windows

package usnbroker

import (
    "context"
    "errors"
    "fmt"
    "os"
    "testing"
    "time"

    "golang.org/x/sys/windows"
)

func TestUSNPipeAvailabilityWaitAndCancellation(t *testing.T) {
    name,err:=windows.UTF16PtrFromString(fmt.Sprintf(`\\.\pipe\FI-USN-WAIT-TEST-%d-%d`,os.Getpid(),time.Now().UnixNano()))
    if err!=nil{t.Fatal(err)}
    ctx,cancel:=context.WithCancel(context.Background())
    cancel()
    if _,err:=connectUSNPipe(ctx,name,time.Second);!errors.Is(err,context.Canceled){
        t.Fatalf("canceled connect returned %v",err)
    }
    listener,err:=windows.CreateNamedPipe(name,windows.PIPE_ACCESS_DUPLEX,
        windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT,2,4096,4096,0,nil)
    if err!=nil{t.Fatal(err)}
    defer windows.CloseHandle(listener)
    first,err:=connectUSNPipe(context.Background(),name,time.Second)
    if err!=nil{t.Fatal(err)}
    defer windows.CloseHandle(first)
    // The only current instance is busy. Publish the next instance while
    // the connector waits, and require native availability to wake it.
    next:=make(chan windows.Handle,1)
    failure:=make(chan error,1)
    go func(){
        time.Sleep(10*time.Millisecond)
        h,e:=windows.CreateNamedPipe(name,windows.PIPE_ACCESS_DUPLEX,
            windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT,2,4096,4096,0,nil)
        if e!=nil{failure<-e;return}
        next<-h
    }()
    second,err:=connectUSNPipe(context.Background(),name,time.Second)
    if err!=nil{t.Fatal(err)}
    defer windows.CloseHandle(second)
    select{
    case h:=<-next: defer windows.CloseHandle(h)
    case e:=<-failure: t.Fatal(e)
    case <-time.After(time.Second):t.Fatal("listener creation not observed")
    }
    if _,err:=connectUSNPipe(context.Background(),name,30*time.Millisecond);err==nil{
        t.Fatal("busy pipe exceeded bounded connection authority")
    }
}
