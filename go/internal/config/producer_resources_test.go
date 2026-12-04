// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package config

import (
	"strings"
	"testing"

	"github.com/Iron-Signal-Systems/fi/go/internal/adaptivework"
)

func adaptiveProposalFixture()string{
	var lines []string
	for _,line:=range strings.Split(independentStorageFixture(),"\n"){
		if !strings.Contains(line,"_writer_sid ="){lines=append(lines,line)}
	}
	return strings.Join(lines,"\n")+"\n"
}

func TestIndependentProducerResourceProposal(t *testing.T){
	base:=adaptiveProposalFixture()
	value,err:=ParseDeploymentProposal(strings.NewReader(base+"collector.workers_max = 8\nsecurity.max_cpu_percent = 65\n"))
	if err!=nil{t.Fatal(err)}
	d:=adaptivework.DefaultSettings()
	collector:=d;collector.MaxWorkers=8
	security:=d;security.MaxCPUPercent=65
	want:=ProducerResourceSettings{Collector:collector,Governed:d,USN:d,Security:security}
	if value.ProducerResources!=want{t.Fatalf("got %+v want %+v",value.ProducerResources,want)}
	if _,err:=Parse(strings.NewReader(independentStorageFixture()+"\ncollector.workers_max = 8\n"));err==nil{
		t.Fatal("runtime accepted adaptive settings without independent Security SID")
	}
}

func TestIndependentProducerResourceBounds(t *testing.T){
	base:=adaptiveProposalFixture()
	for _,bad:=range []string{
		"collector.workers_min = 0\n","governed.workers_max = 17\n",
		"usn.max_cpu_percent = 101\n","security.max_cpu_percent = 0\n",
		"security.workers_min = 12\nsecurity.workers_max = 4\n",
		"collector.workers_max = 2\ncollector.workers_max = 3\n",
	}{
		if _,err:=ParseDeploymentProposal(strings.NewReader(base+bad));err==nil{t.Fatalf("accepted %q",bad)}
	}
	if _,err:=Parse(strings.NewReader(validVersion11OperationalConfiguration()+"collector.workers_max = 16\n"));err==nil{t.Fatal("legacy runtime accepted adaptive setting")}
}
