// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package adaptivework

import (
	"errors"
	"math"
	"sync"
	"time"
)

const (
	MaxWorkers = 16
	DefaultCPUPercent = 50
	DefaultIdleCooldown = 30 * time.Second
)

// Settings describe a single producer, never a host-wide shared pool.
type Settings struct {
	MinWorkers int
	MaxWorkers int
	MaxCPUPercent int
	IdleCooldown time.Duration
}

func DefaultSettings() Settings {
	return Settings{1, MaxWorkers, DefaultCPUPercent, DefaultIdleCooldown}
}

func (s Settings) Validate() error {
	if s.MinWorkers < 1 || s.MaxWorkers < s.MinWorkers || s.MaxWorkers > MaxWorkers ||
		s.MaxCPUPercent < 1 || s.MaxCPUPercent > 100 || s.IdleCooldown <= 0 {
		return errors.New("invalid independent producer worker or CPU settings")
	}
	return nil
}

// CPUPercent derives the process share of total logical-CPU capacity from
// cumulative Windows GetProcessTimes counters, expressed in 100ns units.
// Invalid samples must not be treated as free CPU headroom.
func CPUPercent(before, after uint64, elapsed time.Duration, logicalCPUs int) (float64, error) {
	if after < before || elapsed <= 0 || logicalCPUs < 1 {
		return 0, errors.New("invalid producer CPU sample")
	}
	p := float64(after-before) * 100 / (float64(elapsed)/100 * float64(logicalCPUs))
	if p > 100 { p = 100 }
	return p, nil
}

type Snapshot struct {
	WorkersMin int
	WorkersMax int
	WorkersCurrent int
	WorkersPeak int
	Busy int
	ScaleUps uint64
	ScaleDowns uint64
	CPUPercent float64
	CPUValid bool
	CPUMax int
	Completed uint64
	Failed uint64
	Records uint64
}

// Controller tracks admission permits, not goroutine count. An owner may
// lazily open a worker context only after TryStart grants a permit. Neither
// scaling down nor a CPU observation interrupts an admitted operation.
// A real CPU ceiling must also be enforced by the Windows process/job
// boundary; admission control alone is not a hard scheduler quota.
type Controller struct {
	mu sync.Mutex
	settings Settings
	stats Snapshot
	idleSince time.Time
	lastNow time.Time
}

func New(settings Settings) (*Controller, error) {
	if err := settings.Validate(); err != nil { return nil, err }
	return &Controller{settings: settings, stats: Snapshot{
		WorkersMin:settings.MinWorkers, WorkersMax:settings.MaxWorkers,
		WorkersCurrent:settings.MinWorkers, WorkersPeak:settings.MinWorkers,
		CPUMax:settings.MaxCPUPercent,
	}}, nil
}

// TryStart is called at actual runnable-work admission, not on discovery
// of speculative work. A valid CPU sample is required to grow; invalid CPU
// telemetry leaves the minimum lane available without expanding it.
// A busy lane is never forcibly retired. The caller keeps unadmitted work
// in its own bounded queue and retries after completion or a new sample.
func (c *Controller) TryStart(now time.Time, cpu float64, valid bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reconcile(now, cpu, valid)
	s := &c.stats
	if !s.CPUValid {
		if s.Busy >= s.WorkersMin { return false }
	} else if s.CPUMax < 100 && s.CPUPercent >= float64(s.CPUMax) {
		return false
	}
	if s.Busy >= s.WorkersCurrent {
		if !s.CPUValid || s.WorkersCurrent >= s.WorkersMax { return false }
		s.WorkersCurrent++
		s.ScaleUps++
		if s.WorkersCurrent > s.WorkersPeak { s.WorkersPeak = s.WorkersCurrent }
	}
	s.Busy++
	c.idleSince = time.Time{}
	return true
}

// Finish releases exactly one previously admitted operation. The owner
// supplies actual completed records, not inferred queue size or spool bytes.
func (c *Controller) Finish(records uint64, failed bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stats.Busy == 0 { return errors.New("adaptive producer completion without admission") }
	c.stats.Busy--
	c.stats.Completed++
	c.stats.Records += records
	if failed { c.stats.Failed++ }
	return nil
}

// Reconcile may run on an idle timer even when no work arrives.
func (c *Controller) Reconcile(now time.Time, cpu float64, valid bool) Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reconcile(now, cpu, valid)
	return c.stats
}

func (c *Controller) Stats() Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stats
}

func (c *Controller) reconcile(now time.Time, cpu float64, valid bool) {
	s := &c.stats
	s.CPUValid = valid && !math.IsNaN(cpu) && !math.IsInf(cpu,0) && cpu >= 0 && cpu <= 100
	s.CPUPercent = 0
	if s.CPUValid { s.CPUPercent = cpu }
	if now.IsZero() || (!c.lastNow.IsZero() && now.Before(c.lastNow)) { return }
	c.lastNow = now
	floor := s.WorkersMin
	if s.Busy > floor { floor = s.Busy }
	if s.WorkersCurrent <= floor {
		c.idleSince = time.Time{}
		return
	}
	if c.idleSince.IsZero() { c.idleSince = now }
	if now.Sub(c.idleSince) < c.settings.IdleCooldown { return }
	// Retire only unused capacity and at most one worker per cooldown.
	s.WorkersCurrent--
	s.ScaleDowns++
	c.idleSince = now
}
