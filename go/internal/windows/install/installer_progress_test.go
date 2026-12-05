package install

import (
    "bytes"
    "errors"
    "strings"
    "testing"
    "time"
)

func TestInstallerProgressNestedFailureAndHeartbeat(t *testing.T){
    var out bytes.Buffer
    p:=newInstallerProgress(&out,time.Millisecond)
    outer:=p.begin("configuration")
    inner:=p.begin("service startup")
    deadline:=time.Now().Add(2*time.Second)
    for {
        p.mu.Lock()
        seen:=strings.Contains(out.String(),"WAITING: service startup")
        p.mu.Unlock()
        if seen{break}
        if time.Now().After(deadline){p.close();t.Fatal("heartbeat absent")}
        time.Sleep(time.Millisecond)
    }
    inner(errors.New("test failure"))
    outer(nil)
    p.begin("unverified")
    p.close()
    s:=out.String()
    for _,want:=range []string{"START: configuration","START: service startup","FAIL: service startup","PASS: configuration","STOPPED: unverified","not verified"}{
        if !strings.Contains(s,want){t.Fatalf("missing %q in %s",want,s)}
    }
    if strings.Contains(s,"PASS: service startup")||strings.Contains(s,"PASS: unverified"){t.Fatal("false PASS")}
}
