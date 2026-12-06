// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
	"golang.org/x/sys/windows"
)

const fixturePipeEnv = "FI_TEST_INTERRUPTED_ACCOUNTING_PIPE"
const fixturePipePrefix = `\\.\pipe\FIStorageAccountingFixture-`

// Only the disposable fixture pipe is eligible. Never connect to the
// installed authority or send a graceful Close before termination.
func TestNativeAccountingPipeWriterHelper(t *testing.T) {
	name := os.Getenv(fixturePipeEnv)
	if name == "" {
		return
	}
	if !strings.HasPrefix(name, fixturePipePrefix) {
		t.Fatal("not a fixture pipe")
	}
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(p, clientAccess, 0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED|clientSQOS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := ficustody.NewAccountingClient(&stream{ctx: ctx, h: h})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Reserve("fixture-writer", 256); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(os.Stdout, "FI_PIPE_RESERVATION_ACCEPTED")
	// Parent must kill the process with the reservation outstanding.
	time.Sleep(time.Minute)
	t.Fatal("fixture writer was not interrupted")
}

func TestNativeAccountingPipeDisconnectQuarantinesAndDetaches(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	// Authenticated Users is a test-only token group; production still
	// resolves and admits only exact installed FI service SIDs.
	sid, err := windows.StringToSid("S-1-5-11")
	if err != nil {
		t.Fatal(err)
	}
	clients := map[string]*windows.SID{sid.String(): sid}
	sa, err := pipeSecurity(clients)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("%s%d-%d", fixturePipePrefix, os.Getpid(), time.Now().UnixNano())
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateNamedPipe(p, 3|windows.FILE_FLAG_OVERLAPPED|firstInstance, pipeRejectRemote, 1, pipeBuffer, pipeBuffer, 0, sa)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)

	target := ficustody.AccountedRoot{ID: "fixture-writer", VolumeID: "fixture-volume", LimitBytes: 1000, MinFreeBytes: 1}
	peer := ficustody.AccountedRoot{ID: "fixture-peer", VolumeID: "fixture-volume", LimitBytes: 1000, MinFreeBytes: 1}
	a, err := ficustody.NewStorageAccounting([]ficustody.AccountedRoot{target, peer}, func(string) (uint64, error) { return 10000, nil })
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := ficustody.NewAccountingSessions(a, []ficustody.AccountingGrant{
		{Principal: sid.String(), Roots: []string{target.ID}},
		{Principal: "fixture-peer-principal", Roots: []string{peer.ID}},
	})
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err := overlapped(ctx, h, 0, func(ov *windows.Overlapped) (uint32, error) {
			return 0, windows.ConnectNamedPipe(h, ov)
		})
		if err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			result <- err
			return
		}
		result <- ficustody.ServeAccountingConnection(&stream{ctx: ctx, h: h}, sessions, func() (string, error) {
			return authenticate(h, clients)
		})
	}()
	// Drain kernel I/O before the deferred handle close, even on failure.
	defer func() { cancel(); <-done }()

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestNativeAccountingPipeWriterHelper$")
	cmd.Env = append(os.Environ(), fixturePipeEnv+"="+name)
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil || line != "FI_PIPE_RESERVATION_ACCEPTED\n" {
		t.Fatalf("native authenticated reservation not acknowledged: %q %v", line, err)
	}
	blockers, err := sessions.RootRecoveryBlockers(target.ID)
	if err != nil || len(blockers) != 1 || blockers[0] != sid.String() {
		t.Fatalf("native session not tracked: %v %v", blockers, err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	err = cmd.Wait()
	waited = true
	var exited *exec.ExitError
	if !errors.As(err, &exited) || ctx.Err() != nil {
		t.Fatalf("fixture writer not terminated: %v", err)
	}

	// No manually invoked session Close or Abort: the production wire
	// handler must quarantine and detach on actual kernel disconnect.
	select {
	case err := <-result:
		if !errors.Is(err, ficustody.ErrStorageAccountingPoisoned) {
			t.Fatalf("dirty disconnect did not poison accounting: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("native connection did not drain", ctx.Err())
	}
	blockers, err = sessions.RootRecoveryBlockers(target.ID)
	if err != nil || len(blockers) != 0 {
		t.Fatalf("disconnected session still blocks recovery: %v %v", blockers, err)
	}
	u, err := a.Usage(target.ID)
	if err != nil || !u.Poisoned || u.ReservedBytes != 256 || u.UsedBytes != 0 {
		t.Fatalf("unproven reservation released: %+v %v", u, err)
	}
	other, err := sessions.OpenAuthenticated("fixture-peer-principal")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	r, err := other.Reserve(peer.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Finish(r, 20); err != nil {
		t.Fatal(err)
	}
	// The separate native filesystem fixture proves actual measurement;
	// this transport fixture supplies a known empty logical partition.
	if err := sessions.ReconcilePoisonedRoot(ctx, target.ID, func() (ficustody.AccountedRoot, error) {
		if _, err := sessions.OpenAuthenticated(sid.String()); !errors.Is(err, ficustody.ErrAccountingRecoveryBusy) {
			t.Fatalf("conflicting session admitted during recovery: %v", err)
		}
		return target, nil
	}); err != nil {
		t.Fatal(err)
	}
	u, err = a.Usage(target.ID)
	if err != nil || u.Poisoned || u.ReservedBytes != 0 || u.UsedBytes != 0 {
		t.Fatalf("recovery did not reconcile: %+v %v", u, err)
	}
	v, err := a.Usage(peer.ID)
	if err != nil || v.Poisoned || v.UsedBytes != 20 || v.ReservedBytes != 0 {
		t.Fatalf("peer accounting changed: %+v %v", v, err)
	}
}
