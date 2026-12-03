package crlpull

import "testing"

func TestDNSIdentityBoundary(t *testing.T){
 for _,v:=range []string{"iss-fs-22b.iss.local","Server-10.example.org"}{if !validDNS(v){t.Fatal(v)}}
 for _,v:=range []string{"localhost","127.0.0.1","::1","https://server.example.org","a.example.org:443","a.example.org/path","-a.example.org","a..example.org","a.example.org.","a@b.example.org"}{if validDNS(v){t.Fatal(v)}}
}
