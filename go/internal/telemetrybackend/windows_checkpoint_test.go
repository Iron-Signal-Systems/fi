// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package telemetrybackend

import(
 "context"
 "encoding/json"
 "errors"
 "reflect"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)
type publisherFixtureStore struct{
 state WindowsPublisherState
 writes,failAt int
 commitOnError bool
}
func(s *publisherFixtureStore)Load()(WindowsPublisherState,error){
 raw,err:=json.Marshal(s.state);if err!=nil{return WindowsPublisherState{},err}
 var copy WindowsPublisherState
 err=json.Unmarshal(raw,&copy)
 return copy,err
}
func(s *publisherFixtureStore)Persist(v WindowsPublisherState)error{
 s.writes++
 if s.writes==s.failAt&&!s.commitOnError{return errors.New("injected checkpoint failure")}
 raw,err:=json.Marshal(v);if err!=nil{return err}
 if err:=json.Unmarshal(raw,&s.state);err!=nil{return err}
 if s.writes==s.failAt{return errors.New("injected ambiguous checkpoint reply")}
 return nil
}
type publisherFixturePublication struct{
 publishes,releases int
 failPublish,failRelease,wrongMembership bool
 members []spool.ReleasedBatch
}
func(p *publisherFixturePublication)Publish(_ context.Context,g spool.ReplayGroup)([]spool.ReleasedBatch,error){
 p.publishes++
 if p.failPublish{return nil,errors.New("injected publication failure")}
 members,err:=spool.ReplayGroupMembership(g)
 if err!=nil{return nil,err}
 if p.wrongMembership{return nil,nil}
 if p.members!=nil&&!reflect.DeepEqual(members,p.members){return nil,errors.New("membership changed")}
 p.members=members
 return members,nil
}
func(p *publisherFixturePublication)Release(m []spool.ReleasedBatch)error{
 p.releases++
 if p.failRelease{return errors.New("injected release failure")}
 if !reflect.DeepEqual(m,p.members){return errors.New("release differs")}
 return nil
}
func windowsPublisherFixture()(*publisherFixtureStore,*publisherFixturePublication,*WindowsPublisherIntent){
 before,w,collector,limits:=telemetryPreparationFixture()
 c:=WindowsPublisherCheckpoint{before,strings.Repeat("a",64)}
 next:=WindowsPublisherCheckpoint{WindowsTelemetryCursor{w.Epoch,20},strings.Repeat("b",64)}
 s:=&publisherFixtureStore{state:WindowsPublisherState{Version:WindowsPublisherStateVersion,Host:"host.example",Service:"FIStorageAuthority",Committed:c}}
 return s,&publisherFixturePublication{},&WindowsPublisherIntent{Before:c,After:next,Window:w,Collector:collector,Limits:limits}
}
func TestWindowsPublisherRecoveryAcrossEveryCheckpoint(t *testing.T){
 for _,ambiguous:=range []bool{false,true}{
  for fail:=1;fail<=3;fail++{
   s,p,i:=windowsPublisherFixture()
   s.failAt=fail;s.commitOnError=ambiguous
   run:=func(candidate *WindowsPublisherIntent)error{return AdvanceWindowsPublisher(context.Background(),s.state.Host,s.state.Service,s,p,candidate)}
   if err:=run(i);err==nil{t.Fatal("injected failure not returned",fail,ambiguous)}
   if fail==1&&p.publishes!=0||fail<=2&&p.releases!=0{t.Fatal("side effect before durable boundary",fail,ambiguous)}
   s.failAt=0
   if s.state.Pending==nil&&s.state.Committed==i.Before{if err:=run(i);err!=nil{t.Fatal(err)}}else if err:=run(nil);err!=nil{t.Fatal(err)}
   if s.state.Pending!=nil||s.state.Committed!=i.After||p.releases==0{t.Fatal("did not converge",fail,ambiguous)}
   if (fail==3||fail==2&&ambiguous)&&p.publishes!=1{t.Fatal("committed payload republished",fail,ambiguous,p.publishes)}
  }
 }
}
func TestWindowsPublisherNeverAdvancesOnWrongMembershipOrReleaseFailure(t *testing.T){
 s,p,i:=windowsPublisherFixture()
 run:=func(candidate *WindowsPublisherIntent)error{return AdvanceWindowsPublisher(context.Background(),s.state.Host,s.state.Service,s,p,candidate)}
 p.wrongMembership=true
 if err:=run(i);err==nil||s.state.Committed!=i.Before||s.state.Pending==nil||p.releases!=0{t.Fatal("wrong membership advanced")}
 p.wrongMembership=false;p.failRelease=true
 if err:=run(nil);err==nil||s.state.Committed!=i.After||s.state.Pending==nil{t.Fatal("release failure lost frozen membership")}
 n:=p.publishes;p.failRelease=false
 if err:=run(nil);err!=nil||p.publishes!=n||s.state.Pending!=nil{t.Fatal("release recovery republished",err)}
}
