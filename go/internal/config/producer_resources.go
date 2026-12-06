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
	GovernedObservation adaptivework.Settings
	USN adaptivework.Settings
	Security adaptivework.Settings
    Publication PublicationSettings
    Retirement RetirementSettings
    ServiceCPU ServiceCPUSettings
}

// Non-producer service limits do not activate a new custody inventory.
func (p ProducerResourceSettings) Configured() bool {
 p.ServiceCPU=ServiceCPUSettings{}
 return p!=(ProducerResourceSettings{})
}

func (p ProducerResourceSettings) FiveProducerConfigured()bool{return p.GovernedObservation!=(adaptivework.Settings{})}

// ResolveFiveProducerResources requires explicitly supplied independent
// worker and CPU bounds. Only non-operational controller state is defaulted.
func (p *ProducerResourceSettings) ResolveFiveProducerResources()error{
 if p==nil{return errors.New("FI producer resources missing")}
 lane:=&p.GovernedObservation
 if lane.MinWorkers==0||lane.MaxWorkers==0||lane.MaxCPUPercent==0{return errors.New("FI governed observation worker and CPU settings required")}
 lane.IdleCooldown=adaptivework.DefaultSettings().IdleCooldown
 return lane.Validate()
}

func (p *ProducerResourceSettings) lane(prefix string)*adaptivework.Settings{
	switch prefix{
	case "collector":return &p.Collector
	case "governed":return &p.Governed
	case "governed_observation":return &p.GovernedObservation
	case "usn":return &p.USN
	case "security":return &p.Security
	default:return nil
	}
}

func assignProducerResourceSetting(p *ProducerResourceSettings,key,raw string)(bool,error){
    if handled,err:=assignServiceCPUSetting(&p.ServiceCPU,key,raw);handled{return true,err}
    if handled,err:=assignRetirementSetting(&p.Retirement,key,raw);handled{return true,err}
    if handled,err:=assignPublicationSetting(&p.Publication,key,raw);handled{return true,err}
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
// Runtime activation requires an exact installed five-writer inventory.
// Deployment proposals cannot supply SIDs; the fresh installer binds them
// from authoritative AD before any service activation.
func validateProducerResources(value *Config,seen map[string]struct{},deployment bool)error{
	p:=&value.ProducerResources
	if !p.Configured(){return nil}
	if err:=ResolvePublicationSettings(value);err!=nil{return err}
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
	if !deployment{
        if err:=validateConfiguredWriterInventory(*value);err!=nil{return err}
    }
	return nil
}

// Validate the complete prospective fifth producer contract before the
// final activation gate. This is structural only, never runtime admission.
func validateFiveProducerActivationContract(c *Config,deployment bool)error{
 if c==nil||c.VersionID!=Version11||c.Storage.Layout!=IndependentStorageLayout||c.Collector.USNMode!="volume-source-v1"||!c.BoundedStorage.Configured()||!c.ProducerResources.FiveProducerConfigured()||!c.BoundedStorage.FiveProducerConfigured(){
  return errors.New("complete bounded observation resources and storage required")
 }
 if err:=c.ProducerResources.ResolveFiveProducerResources();err!=nil{return err}
 if err:=c.BoundedStorage.ProducerCapacity.Validate();err!=nil{return err}
 if !deployment{
  if err:=c.Storage.IndependentWriters.ValidateFiveProducers();err!=nil{return err}
 }
 return nil
}

func validateConfiguredWriterInventory(c Config)error{
 if c.ProducerResources.FiveProducerConfigured(){return c.Storage.IndependentWriters.ValidateFiveProducers()}
 return c.Storage.IndependentWriters.ValidateForProducers(c.ProducerResources.Configured())
}
