// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package config

import (
 "errors"
 "fmt"
 "math/big"
 "sort"
 "strconv"
 "strings"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

type WorkingVolumeSettings struct{
 Drive,Root string
 RolloverSize uint64
 MinFree uint64
}

type BoundedStorageSettings struct{
 WorkingMultiplier uint64
 ProducerCapacity ficustody.ProducerCapacityPolicies
 Volumes []WorkingVolumeSettings
 PoolPath,PoolMode string
 PoolMaxSize uint64
 // Explicit fresh-install storage topology. Never infer from directory presence.
 SharedSpillover bool
 PoolOutageWindow time.Duration
 DeliveryWorkers int
 // Zero preserves ordinary delivery to an older receiver. Nonzero
 // requires a deployed peer that supports signed recovery sessions.
 RecoveryMembers int
}

func (b BoundedStorageSettings) Configured()bool{
 return b.IndependentProducerCapacityConfigured()||b.WorkingMultiplier!=0||len(b.Volumes)!=0||b.PoolPath!=""||b.PoolMode!=""||
 b.PoolMaxSize!=0||b.SharedSpillover||b.PoolOutageWindow!=0||b.DeliveryWorkers!=0||b.RecoveryMembers!=0
}

func assignBoundedStorageSetting(b *BoundedStorageSettings,key,raw string)(bool,error){
 if handled,err:=assignProducerCapacitySetting(&b.ProducerCapacity,key,raw);handled{return true,err}
 switch key{
 case "storage.working.rollover_multiplier":
  n,err:=strconv.ParseUint(raw,10,64)
  if err!=nil||n<3||n>16{return true,errors.New("FI working rollover multiplier must be an integer from 3 to 16")}
  b.WorkingMultiplier=n
 case "sender.pool.shared_spillover":
  switch raw{
  case "true":b.SharedSpillover=true
  case "false":b.SharedSpillover=false
  default:return true,errors.New("FI shared spillover must be true or false")
  }
 case "sender.pool.path":
  b.PoolPath=raw
 case "sender.pool.mode":
  if raw!="size"&&raw!="time"{return true,errors.New("FI sender pool mode must be size or time")}
  b.PoolMode=raw
 case "sender.pool.max_size":
  n,err:=parsePositiveUint64(key,raw)
  if err!=nil{return true,err}
  b.PoolMaxSize=n
 case "sender.pool.outage_window":
  d,err:=parsePositiveDuration(key,raw)
  if err!=nil{return true,err}
  b.PoolOutageWindow=d
 case "sender.generation_recovery_max_members":
  n,err:=strconv.ParseUint(raw,10,32)
  if err!=nil||n==1||n>transportgeneration.MaxRecoverySessionMembers{return true,errors.New("FI generation recovery members must be zero or between 2 and the protocol ceiling")}
  b.RecoveryMembers=int(n)
 case "sender.delivery_workers":
  n,err:=strconv.ParseUint(raw,10,32)
  if err!=nil||n<1||n>16{return true,errors.New("FI delivery workers must be an integer from 1 to 16")}
  b.DeliveryWorkers=int(n)
 default:
  if !strings.HasPrefix(key,"storage.volume."){return false,nil}
  parts:=strings.Split(key,".")
  if len(parts)!=4||len(parts[2])!=1||parts[2][0]<'A'||parts[2][0]>'Z'{
   return true,errors.New("FI storage volume key requires one uppercase drive letter")
  }
  drive:=parts[2]
  index:=-1
  for i,v:=range b.Volumes{if v.Drive==drive{index=i;break}}
  if index<0{b.Volumes=append(b.Volumes,WorkingVolumeSettings{Drive:drive});index=len(b.Volumes)-1}
  v:=&b.Volumes[index]
  switch parts[3]{
  case "root":v.Root=raw
  case "rollover_size":
   n,err:=parsePositiveUint64(key,raw)
   if err!=nil{return true,err}
   v.RolloverSize=n
  case "min_free":
   n,err:=parsePositiveUint64(key,raw)
   if err!=nil{return true,err}
   v.MinFree=n
  default:return true,fmt.Errorf("unknown FI volume setting %q",key)
  }
 }
 return true,nil
}

func canonicalStorageRoot(path string)(string,error){
 layout,err:=ficustody.NewWindowsLayout(path)
 if err!=nil{return "",err}
 // Structural normalization is deliberately not native ACL admission.
 return layout.Root,nil
}

func storageRootsOverlap(a,b string)bool{
 a,b=strings.ToLower(strings.TrimRight(a,"\\")),strings.ToLower(strings.TrimRight(b,"\\"))
 return a==b||strings.HasPrefix(a,b+"\\")||strings.HasPrefix(b,a+"\\")
}

func validateBoundedStorage(c *Config,deployment bool)error{
 b:=&c.BoundedStorage
 if !b.Configured(){return nil}
 if c.VersionID!=Version11||c.Storage.Layout!=IndependentStorageLayout||
  c.Collector.USNMode!="volume-source-v1"||!c.ProducerResources.Configured(){
  return errors.New("FI bounded storage requires explicit four-producer independent volume-source configuration")
 }
 if c.Sender.GenerationInterval<=0||b.WorkingMultiplier<3||b.WorkingMultiplier>16||
  len(b.Volumes)==0||b.PoolMaxSize==0||b.DeliveryWorkers<1||b.DeliveryWorkers>16{
  return errors.New("FI bounded storage requires rollover cadence, multiplier, volume inventory, hard pool bound and delivery workers")
 }
 if b.SharedSpillover&&(!b.FiveProducerConfigured()||!c.ProducerResources.FiveProducerConfigured()){
  return errors.New("FI shared spillover requires all five independent producer policies and resources")
 }
 if b.RecoveryMembers<0||b.RecoveryMembers==1||b.RecoveryMembers>transportgeneration.MaxRecoverySessionMembers{return errors.New("invalid FI generation recovery member limit")}
 switch b.PoolMode{
 case "size":
  if b.PoolOutageWindow!=0{return errors.New("FI fixed pool size cannot declare an outage window")}
 case "time":
  if b.PoolOutageWindow<c.Sender.GenerationInterval{return errors.New("FI pool outage window must cover at least one rollover")}
 default:return errors.New("FI sender pool mode is required")
 }
 pool,err:=canonicalStorageRoot(b.PoolPath)
 if err!=nil{return fmt.Errorf("FI sender pool: %w",err)}
 b.PoolPath=pool
 anchor,err:=canonicalStorageRoot(c.Storage.CustodyRoot)
 if err!=nil{return err}
 if storageRootsOverlap(pool,anchor){return errors.New("FI pool must be distinct from existing custody anchor")}
 drives:=map[string]bool{}
 anchorFound:=false
 for i:=range b.Volumes{
  v:=&b.Volumes[i]
  root,err:=canonicalStorageRoot(v.Root)
  if err!=nil{return fmt.Errorf("FI volume %s: %w",v.Drive,err)}
  v.Root=root
  if root[:1]!=v.Drive||drives[v.Drive]||v.MinFree==0{return fmt.Errorf("FI volume %s root, reserve or inventory invalid",v.Drive)}
  drives[v.Drive]=true
  if _,err:=WorkingStorageLimit(v.RolloverSize,b.WorkingMultiplier);err!=nil{return fmt.Errorf("FI volume %s: %w",v.Drive,err)}
  if strings.EqualFold(root,anchor){anchorFound=true}else if storageRootsOverlap(root,anchor){return errors.New("FI working root overlaps existing custody anchor")}
  if storageRootsOverlap(root,pool){return errors.New("FI working root overlaps sender pool")}
  for _,g:=range c.GovernedRoots{
   if storageRootsOverlap(root,g){return fmt.Errorf("FI working root overlaps governed root %q",g)}
  }
 }
 if !anchorFound{return errors.New("FI working inventory must include the existing custody anchor")}
 for _,g:=range c.GovernedRoots{
  if len(g)<1||!drives[strings.ToUpper(g[:1])]{return fmt.Errorf("FI governed root %q has no configured working volume",g)}
  if storageRootsOverlap(pool,g){return fmt.Errorf("FI sender pool overlaps governed root %q",g)}
 }
 if b.IndependentProducerCapacityConfigured(){
  if err:=b.ProducerCapacity.Validate();err!=nil{return err}
 }
 sort.Slice(b.Volumes,func(i,j int)bool{return b.Volumes[i].Drive<b.Volumes[j].Drive})
 // Installed configuration still requires all four distinct writer SIDs.
 // The SCM authority dependency, native source seed, and per-lane capacity
 // admission are verified at service startup. No legacy fallback is permitted.
 if !deployment{
  if err:=validateConfiguredWriterInventory(*c);err!=nil{return err}
 }
 return nil
}

// PoolCapacity estimates the compressed storage necessary for a measured
// observation window. Round upward exactly; never use age as a deletion
// policy. The hard size bound remains authoritative. Unknown measurements
// use the hard maximum and explicitly report that no estimate exists.
type PoolCapacity struct{
 Required,Limit uint64
 Measured,ExceedsHardLimit bool
}

func (b BoundedStorageSettings) EstimatePoolCapacity(compressedBytes uint64,observed time.Duration)(PoolCapacity,error){
 if b.PoolMaxSize==0{return PoolCapacity{},errors.New("FI pool hard maximum missing")}
 if b.PoolMode=="size"{return PoolCapacity{Required:b.PoolMaxSize,Limit:b.PoolMaxSize},nil}
 if b.PoolMode!="time"||b.PoolOutageWindow<=0{return PoolCapacity{},errors.New("FI pool sizing policy invalid")}
 if compressedBytes==0||observed<=0{return PoolCapacity{Limit:b.PoolMaxSize},nil}
 numerator:=new(big.Int).Mul(new(big.Int).SetUint64(compressedBytes),big.NewInt(int64(b.PoolOutageWindow)))
 divisor:=big.NewInt(int64(observed))
 numerator.Add(numerator,new(big.Int).Sub(divisor,big.NewInt(1)))
 required:=numerator.Quo(numerator,divisor)
 if !required.IsUint64(){return PoolCapacity{Required:^uint64(0),Limit:b.PoolMaxSize,Measured:true,ExceedsHardLimit:true},nil}
 n:=required.Uint64()
 result:=PoolCapacity{Required:n,Limit:n,Measured:true}
 if n>b.PoolMaxSize{result.Limit=b.PoolMaxSize;result.ExceedsHardLimit=true}
 return result,nil
}
