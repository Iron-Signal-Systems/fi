// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

const baselineLiveInterval = 5 * time.Second

type baselineLiveThroughput struct {
	path,root,runID string
	workers int
	admission *baselineAdaptiveAdmission
	started time.Time
	attempts,observed,errors,prepared,committed atomic.Uint64
	busy atomic.Int64
	stop chan bool
	done chan struct{}
}

type baselineLiveSample struct {
	Version string `json:"version"`
	Root string `json:"root"`
	RunID string `json:"run_id"`
	PID int `json:"pid"`
	StartedUTC time.Time `json:"started_utc"`
	SampledUTC time.Time `json:"sampled_utc"`
	Running bool `json:"running"`
	Completed bool `json:"completed"`
	WorkersConfigured int `json:"workers_configured"`
	WorkersBusy int64 `json:"workers_busy"`
	AdaptiveWorkersMin int `json:"adaptive_workers_min,omitempty"`
	AdaptiveWorkersCurrent int `json:"adaptive_workers_current,omitempty"`
	AdaptiveWorkersPeak int `json:"adaptive_workers_peak,omitempty"`
	AdaptiveWorkersBusy int `json:"adaptive_workers_busy,omitempty"`
	AdaptiveScaleUps uint64 `json:"adaptive_scale_ups,omitempty"`
	AdaptiveScaleDowns uint64 `json:"adaptive_scale_downs,omitempty"`
	ProducerCPUPercent float64 `json:"producer_cpu_percent"`
	ProducerCPUValid bool `json:"producer_cpu_valid"`
	ProducerCPUMax int `json:"producer_cpu_max,omitempty"`
	ObservationAttempts uint64 `json:"observation_attempts"`
	ObservationsReturned uint64 `json:"observations_returned"`
	ObservationErrors uint64 `json:"observation_errors"`
	RecordsPrepared uint64 `json:"records_prepared"`
	RecordsCommitted uint64 `json:"records_committed"`
	WindowSeconds float64 `json:"window_seconds"`
	ObservationsPerSecond float64 `json:"observations_per_second"`
	ObservationsPerMinute float64 `json:"observations_per_minute"`
	RecordsPreparedPerSecond float64 `json:"records_prepared_per_second"`
	RecordsPreparedPerMinute float64 `json:"records_prepared_per_minute"`
}

// This is replaceable, non-evidence process telemetry. It is never read by
// resume, verification, acceptance, custody release, or baseline completion.
// Metrics describe the current stream invocation (not previous checkpoints).
// The sampler is independent of the publisher and does not query Event Log.
func newBaselineLiveThroughput(dir,root,runID string,workers int,admissions ...*baselineAdaptiveAdmission)*baselineLiveThroughput{
	m:=&baselineLiveThroughput{path:filepath.Join(dir,"live-throughput.json"),
		root:root,runID:runID,workers:workers,started:time.Now(),
		stop:make(chan bool,1),done:make(chan struct{})}
	if len(admissions)==1{m.admission=admissions[0]}
	go m.run()
	return m
}

func (m *baselineLiveThroughput) Close(completed bool){
	m.stop<-completed
	<-m.done
}

func (m *baselineLiveThroughput) sample(now time.Time,prev baselineLiveSample,running,completed bool)baselineLiveSample{
	current:=baselineLiveSample{
		Version:"fi-baseline-live-throughput/1",Root:m.root,RunID:m.runID,PID:os.Getpid(),
		StartedUTC:m.started.UTC(),SampledUTC:now.UTC(),Running:running,Completed:completed,
		WorkersConfigured:m.workers,WorkersBusy:m.busy.Load(),
		ObservationAttempts:m.attempts.Load(),ObservationsReturned:m.observed.Load(),
		ObservationErrors:m.errors.Load(),RecordsPrepared:m.prepared.Load(),RecordsCommitted:m.committed.Load(),
	}
	if m.admission!=nil{
		s:=m.admission.reconcile(now)
		current.AdaptiveWorkersMin=s.WorkersMin
		current.AdaptiveWorkersCurrent=s.WorkersCurrent
		current.AdaptiveWorkersPeak=s.WorkersPeak
		current.AdaptiveWorkersBusy=s.Busy
		current.AdaptiveScaleUps=s.ScaleUps
		current.AdaptiveScaleDowns=s.ScaleDowns
		current.ProducerCPUPercent=s.CPUPercent
		current.ProducerCPUValid=s.CPUValid
		current.ProducerCPUMax=s.CPUMax
	}
	start:=prev.SampledUTC
	if start.IsZero(){start=m.started}
	current.WindowSeconds=now.Sub(start).Seconds()
	if current.WindowSeconds>0{
		current.ObservationsPerSecond=float64(current.ObservationsReturned-prev.ObservationsReturned)/current.WindowSeconds
		current.ObservationsPerMinute=current.ObservationsPerSecond*60
		current.RecordsPreparedPerSecond=float64(current.RecordsPrepared-prev.RecordsPrepared)/current.WindowSeconds
		current.RecordsPreparedPerMinute=current.RecordsPreparedPerSecond*60
	}
	return current
}

func (m *baselineLiveThroughput) run(){
	defer close(m.done)
	ticker:=time.NewTicker(baselineLiveInterval)
	defer ticker.Stop()
	previous:=baselineLiveSample{SampledUTC:m.started}
	for{
		select{
		case <-ticker.C:
			next:=m.sample(time.Now(),previous,true,false)
			// No evidence dependency. A transient diagnostic-file sharing
			// violation must not stop or delay the producer.
			if writeBaselineLiveSample(m.path,next)==nil{previous=next}
		case completed:=<-m.stop:
			_ =writeBaselineLiveSample(m.path,m.sample(time.Now(),previous,false,completed))
			return
		}
	}
}

func writeBaselineLiveSample(path string,value baselineLiveSample)error{
	raw,err:=json.Marshal(value)
	if err!=nil{return err}
	f,err:=os.CreateTemp(filepath.Dir(path),".fi-live-throughput-*.tmp")
	if err!=nil{return err}
	defer func(){_ =f.Close();_ =os.Remove(f.Name())}()
	if _,err:=f.Write(raw);err!=nil{return err}
	if err:=f.Close();err!=nil{return err}
	// Not a durable evidence object: no FlushFileBuffers or per-record I/O.
	return os.Rename(f.Name(),path)
}
