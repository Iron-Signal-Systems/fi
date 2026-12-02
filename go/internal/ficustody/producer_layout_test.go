// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package ficustody

import (
 "strings"
 "testing"
)

func TestIndependentProducerLayoutExactOwnership(t *testing.T){
 l,err:=NewIndependentWindowsLayout(`D:\FI\custody`)
 if err!=nil{t.Fatal(err)}
 seen:=map[string]bool{}
 for _,id:=range ProducerIDs(){
  p,err:=l.Producer(id)
  if err!=nil{t.Fatal(err)}
  if err:=l.VerifyProducer(p);err!=nil{t.Fatal(err)}
  for _,path:=range []string{p.Root,p.State,p.Work,p.Spool,p.Release,p.PublicationLock,p.FrozenRaw,p.SenderStage}{
   key:=strings.ToLower(path)
   if !strings.HasPrefix(key,strings.ToLower(l.Root())+`\`)||seen[key]{t.Fatalf("shared or foreign namespace %s",path)}
   seen[key]=true
  }
  if (p.Capture!="")!=(id==USNProducer){t.Fatal("raw capture ownership leaked")}
 }
 p,_:=l.Producer(ServerProducer)
 g,_:=l.Producer(GovernedProducer)
 for _,mutate:=range []func(*ProducerLayout){
  func(p *ProducerLayout){p.Spool=g.Spool},
  func(p *ProducerLayout){p.Release=g.Release},
  func(p *ProducerLayout){p.State=g.State},
  func(p *ProducerLayout){p.Work=g.Work},
  func(p *ProducerLayout){p.PublicationLock=g.PublicationLock},
  func(p *ProducerLayout){p.FrozenRaw=g.FrozenRaw},
  func(p *ProducerLayout){p.SenderStage=g.SenderStage},
  func(p *ProducerLayout){p.Capture=l.Root()+`\usn\capture`},
 }{
  q:=p;mutate(&q)
  if err:=l.VerifyProducer(q);err==nil{t.Fatal("foreign path accepted")}
 }
 for _,id:=range []ProducerID{"","../collector","sender","Collector","usn\\spool"}{
  if _,err:=l.Producer(id);err==nil{t.Fatalf("invalid producer %q accepted",id)}
 }
 if _,err:=(IndependentLayout{}).Producer(ServerProducer);err==nil{t.Fatal("zero layout accepted")}
}
