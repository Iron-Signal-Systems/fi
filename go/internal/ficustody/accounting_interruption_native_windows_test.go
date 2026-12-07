// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

const interruptedWriterEnv = "FI_TEST_INTERRUPTED_WRITER_FILE"

// The child intentionally never settles the reservation. Its parent owns
// the fixture session and simulates the server's disconnect notification
// only after the real Windows process has exited.
func TestNativeInterruptedWriterHelper(t *testing.T) {
	path := os.Getenv(interruptedWriterEnv)
	if path == "" {
		return
	}
	if filepath.Base(path) != "interrupted.bin" {
		t.Fatal("unexpected fixture name")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(make([]byte, 73)); err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(os.Stdout, "FI_FIXTURE_WRITTEN")
	// The parent terminates this process while the file is still open.
	time.Sleep(time.Minute)
	t.Fatal("parent did not interrupt fixture")
}

func interruptNativeWriter(t *testing.T, path string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestNativeInterruptedWriterHelper$")
	cmd.Env = append(os.Environ(), interruptedWriterEnv+"="+path)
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
	if err != nil || line != "FI_FIXTURE_WRITTEN\n" {
		t.Fatalf("writer did not reach durable interruption boundary: %q %v", line, err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	err = cmd.Wait()
	waited = true
	var exited *exec.ExitError
	if !errors.As(err, &exited) || ctx.Err() != nil {
		t.Fatalf("expected interrupted child process: %v; context: %v", err, ctx.Err())
	}
}

func TestNativeInterruptedWriterMeasuredRecovery(t *testing.T) {
	for _, rejectAlias := range []bool{false, true} {
		name := "reconcile"
		if rejectAlias {
			name = "reject-hard-link"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			target := nativeAccountingFixture(t)
			peer := nativeAccountingFixture(t)
			if err := os.WriteFile(filepath.Join(peer.Spec.Path, "peer.bin"), []byte("peer"), 0600); err != nil {
				t.Fatal(err)
			}
			inventory, err := MeasureBoundedRootInventory(ctx, []BoundedRootWitness{target, peer}, 100)
			if err != nil {
				t.Fatal(err)
			}
			id, peerID := inventory[0].ID, inventory[1].ID
			a, err := NewStorageAccounting(inventory, NativeVolumeFreeBytes)
			if err != nil {
				t.Fatal(err)
			}
			s, err := NewAccountingSessions(a, []AccountingGrant{
				{Principal: "writer", Roots: []string{id}},
				{Principal: "sender", Roots: []string{id}},
				{Principal: "peer", Roots: []string{peerID}},
			})
			if err != nil {
				t.Fatal(err)
			}
			writer := mustAccountingSession(t, s, "writer")
			sender := mustAccountingSession(t, s, "sender")
			other := mustAccountingSession(t, s, "peer")
			defer other.Close()
			if _, err := writer.Reserve(id, 256); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(target.Spec.Path, "interrupted.bin")
			interruptNativeWriter(t, file)
			if err := writer.Close(); !errors.Is(err, ErrStorageAccountingPoisoned) {
				t.Fatalf("dirty close did not quarantine: %v", err)
			}
			before, err := a.Usage(id)
			if err != nil || !before.Poisoned || before.ReservedBytes != 256 || before.UsedBytes != 0 {
				t.Fatalf("unproven refund: %+v %v", before, err)
			}
			measure := func() (AccountedRoot, error) {
				items, err := MeasureBoundedRootInventory(ctx, []BoundedRootWitness{target}, 100)
				if err != nil {
					return AccountedRoot{}, err
				}
				return items[0], nil
			}
			if err := s.ReconcilePoisonedRoot(ctx, id, func() (AccountedRoot, error) {
				t.Fatal("measurement started with live sender session")
				return AccountedRoot{}, nil
			}); !errors.Is(err, ErrAccountingRecoveryBusy) {
				t.Fatalf("live sender did not block recovery: %v", err)
			}
			if err := sender.Close(); err != nil {
				t.Fatal(err)
			}
			if rejectAlias {
				if err := os.Link(file, filepath.Join(target.Spec.Path, "alias.bin")); err != nil {
					t.Fatal(err)
				}
			}
			err = s.ReconcilePoisonedRoot(ctx, id, func() (AccountedRoot, error) {
				if _, err := s.OpenAuthenticated("writer"); !errors.Is(err, ErrAccountingRecoveryBusy) {
					t.Fatalf("conflicting writer admitted: %v", err)
				}
				r, err := other.Reserve(peerID, 1)
				if err != nil {
					t.Fatal("unrelated producer blocked", err)
				}
				if err := other.Finish(r, 0); err != nil {
					t.Fatal(err)
				}
				return measure()
			})
			after, usageErr := a.Usage(id)
			if usageErr != nil {
				t.Fatal(usageErr)
			}
			if rejectAlias {
				if err == nil || !after.Poisoned || after.ReservedBytes != 256 || after.UsedBytes != 0 {
					t.Fatalf("ambiguous inventory changed ledger: %+v %v", after, err)
				}
			} else {
				if err != nil || after.Poisoned || after.ReservedBytes != 0 || after.UsedBytes != 73 {
					t.Fatalf("incorrect measured recovery: %+v %v", after, err)
				}
				resumed := mustAccountingSession(t, s, "writer")
				r, err := resumed.Reserve(id, 1)
				if err != nil {
					t.Fatal(err)
				}
				if err := resumed.Finish(r, 0); err != nil {
					t.Fatal(err)
				}
				if err := resumed.Close(); err != nil {
					t.Fatal(err)
				}
			}
			peerUsage, err := a.Usage(peerID)
			if err != nil || peerUsage.Poisoned || peerUsage.UsedBytes != 4 || peerUsage.ReservedBytes != 0 {
				t.Fatalf("peer accounting changed: %+v %v", peerUsage, err)
			}
		})
	}
}
