// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package config

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/Iron-Signal-Systems/fi/go/internal/adaptivework"
)

// ProducerResourceSettings is an explicit, independent four-producer
// configuration contract. Its zero value denotes the existing three-lane
// deployment. Legacy baseline settings are not silently reinterpreted.
type ProducerResourceSettings struct {
	Collector adaptivework.Settings
	Governed adaptivework.Settings
	USN adaptivework.Settings
	Security adaptivework.Settings
}

func (p ProducerResourceSettings) Configured() bool {return p!=(ProducerResourceSettings{})}

func (p *ProducerResourceSettings) lane(prefix string)*adaptivework.Settings{
	switch prefix{
	case "collector":return &p.Collector
	case "governed":return &p.Governed
	case "usn":return &p.USN
	case "security":return &p.Security
	default:return nil
	}
}

func assignProducerResourceSetting(p *ProducerResourceSettings,key,raw string)(bool,error){
	prefix,field,ok:=strings.Cut(key,".")
	if !ok{return false,nil}
	lane:=p.lane(prefix)
	if lane==nil{return false,nil}
	switch field{
	case "workers_min","workers_max","max_cpu_percent":
	default:return false,nil
	}
	limit:=adaptivework.MaxWorkers
	if field=="max_cpu_percent"{limit=100}
	n,err:=strconv.ParseUint(raw,10,32)
	if err!=nil||n<1||n>uint64(limit){return true,fmt.Errorf("%s must be an integer from 1 to %d",key,limit)}
	switch field{
	case "workers_min":lane.MinWorkers=int(n)
	case "workers_max":lane.MaxWorkers=int(n)
	case "max_cpu_percent":lane.MaxCPUPercent=int(n)
	}
	return true,nil
}

// Explicit configuration may override any subset of the approved defaults,
// but all four producer settings are resolved and validated together.
// Runtime activation is deliberately blocked until the four-service installer
// and all enforcement paths are implemented. Never silently accept a setting
// that has no effect in the currently deployable three-producer runtime.
func validateProducerResources(value *Config,seen map[string]struct{},deployment bool)error{
	p:=&value.ProducerResources
	if !p.Configured(){return nil}
	if value.VersionID!=Version11||value.Storage.Layout!=IndependentStorageLayout||value.Collector.USNMode!="volume-source-v1"{
		return errors.New("adaptive producer settings require the independent volume-source configuration")
	}
	for _,prefix:=range []string{"collector","governed","usn","security"}{
		lane:=p.lane(prefix)
		defaults:=adaptivework.DefaultSettings()
		if _,ok:=seen[prefix+".workers_min"];!ok{lane.MinWorkers=defaults.MinWorkers}
		if _,ok:=seen[prefix+".workers_max"];!ok{lane.MaxWorkers=defaults.MaxWorkers}
		if _,ok:=seen[prefix+".max_cpu_percent"];!ok{lane.MaxCPUPercent=defaults.MaxCPUPercent}
		lane.IdleCooldown=defaults.IdleCooldown
		if err:=lane.Validate();err!=nil{return fmt.Errorf("%s: %w",prefix,err)}
	}
	if !deployment{return errors.New("four-producer adaptive runtime is not yet authorized for activation")}
	return nil
}
