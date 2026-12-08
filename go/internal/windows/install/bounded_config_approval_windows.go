// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import(
 "errors"
 "fmt"
 "slices"
 "sort"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

// Never alias the operator's volume slice across approval or normalize
// the caller's memory. The configuration parser remains the validator.
func cloneApprovedBoundedStorage(b config.BoundedStorageSettings)config.BoundedStorageSettings{
 b.Volumes=append([]config.WorkingVolumeSettings(nil),b.Volumes...)
 sort.Slice(b.Volumes,func(i,j int)bool{return b.Volumes[i].Drive<b.Volumes[j].Drive})
 return b
}
func sameApprovedBoundedStorage(a,b config.BoundedStorageSettings)bool{
 return a.ProducerCapacity==b.ProducerCapacity&&a.WorkingMultiplier==b.WorkingMultiplier&&a.PoolPath==b.PoolPath&&a.PoolMode==b.PoolMode&&
  a.PoolMaxSize==b.PoolMaxSize&&a.PoolOutageWindow==b.PoolOutageWindow&&a.DeliveryWorkers==b.DeliveryWorkers&&a.RecoveryMembers==b.RecoveryMembers&&a.SharedSpillover==b.SharedSpillover&&
  slices.Equal(a.Volumes,b.Volumes)
}
func renderApprovedBoundedStorage(w *strings.Builder,b config.BoundedStorageSettings)error{
 if w==nil||strings.ContainsAny(b.PoolPath+b.PoolMode,"\r\n"){return errors.New("FI bounded storage contains invalid line break")}
 fmt.Fprintf(w,"\nstorage.working.rollover_multiplier = %d\n",b.WorkingMultiplier)
 if b.IndependentProducerCapacityConfigured(){
  if err:=b.ProducerCapacity.Validate();err!=nil{return err}
  policies:=[]struct{name string;p ficustody.ProducerCapacityPolicy}{
   {"collector",b.ProducerCapacity.Collector},{"governed",b.ProducerCapacity.Governed},{"usn",b.ProducerCapacity.USN},{"security",b.ProducerCapacity.Security},
  }
  if b.FiveProducerConfigured(){policies=append(policies,struct{name string;p ficustody.ProducerCapacityPolicy}{"governed_observation",b.ProducerCapacity.GovernedObservation})}
  for _,v:=range policies{
   fmt.Fprintf(w,"storage.producer.%s.rollover_size = %s\nstorage.producer.%s.rollover_multiplier = %d\n",v.name,config.FormatStorageSize(v.p.RolloverBytes),v.name,v.p.WorkingMultiplier)
  }
 }
 for _,v:=range b.Volumes{
  if len(v.Drive)!=1||v.Drive[0]<'A'||v.Drive[0]>'Z'||strings.ContainsAny(v.Root,"\r\n"){return errors.New("FI bounded volume contains invalid key or path")}
  fmt.Fprintf(w,"storage.volume.%s.root = %s\nstorage.volume.%s.rollover_size = %s\nstorage.volume.%s.min_free = %s\n",v.Drive,v.Root,v.Drive,config.FormatStorageSize(v.RolloverSize),v.Drive,config.FormatStorageSize(v.MinFree))
 }
 fmt.Fprintf(w,"sender.pool.path = %s\nsender.pool.mode = %s\nsender.pool.max_size = %s\nsender.delivery_workers = %d\n",b.PoolPath,b.PoolMode,config.FormatStorageSize(b.PoolMaxSize),b.DeliveryWorkers)
 if b.SharedSpillover{fmt.Fprintln(w,"sender.pool.shared_spillover = true")}
 if b.RecoveryMembers!=0{fmt.Fprintf(w,"sender.generation_recovery_max_members = %d\n",b.RecoveryMembers)}
 if b.PoolOutageWindow!=0{fmt.Fprintf(w,"sender.pool.outage_window = %s\n",b.PoolOutageWindow)}
 return nil
}
