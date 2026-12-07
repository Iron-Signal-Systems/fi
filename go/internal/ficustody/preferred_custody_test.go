// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package ficustody

import (
    "errors"
    "testing"
)

func TestPreferredCustodyReservation(t *testing.T) {
    uncertain := errors.New("unknown reservation result")
    cases := []struct {
        name string
        working, pool error
        want CustodyDestination
        poolCalls int
        capacity bool
    }{
        {"normal", nil, nil, WorkingDestination, 0, false},
        {"working full", ErrWorkingCapacity, nil, SpilloverDestination, 1, false},
        {"physical reserve", ErrVolumeReserve, nil, SpilloverDestination, 1, false},
        {"both full", ErrWorkingCapacity, ErrWorkingCapacity, 0, 1, true},
        {"uncertain working", uncertain, nil, 0, 0, false},
        {"mixed working", errors.Join(ErrWorkingCapacity, uncertain), nil, 0, 0, false},
        {"uncertain pool", ErrWorkingCapacity, uncertain, 0, 1, false},
    }
    for _, tc := range cases {
        t.Run(tc.name, func(t *testing.T) {
            calls, settled := 0, CustodyDestination(0)
            reserve := func(dest CustodyDestination, deny error) ReserveCustodyFunc {
                return func(n uint64) (func(uint64) error, error) {
                    if n != 1024 { t.Fatalf("changed transaction peak: %d", n) }
                    if dest == SpilloverDestination { calls++ }
                    if deny != nil { return nil, deny }
                    return func(actual uint64) error {
                        if actual != 512 { t.Fatalf("changed settlement: %d", actual) }
                        settled = dest
                        return nil
                    }, nil
                }
            }
            dest, finish, err := ReservePreferredCustody(1024, reserve(WorkingDestination, tc.working), reserve(SpilloverDestination, tc.pool))
            if dest != tc.want || calls != tc.poolCalls || IsCapacityDenial(err) != tc.capacity {
                t.Fatalf("destination=%v calls=%d error=%v", dest, calls, err)
            }
            if tc.want == 0 {
                if err == nil || finish != nil { t.Fatal("denial granted a reservation") }
            } else {
                if err != nil || finish == nil { t.Fatalf("missing reservation: %v", err) }
                if err := finish(512); err != nil || settled != dest { t.Fatalf("incorrect settlement: %v %v", settled, err) }
            }
        })
    }
}

func TestPreferredCustodyRejectsAmbiguousReservation(t *testing.T) {
    pool := func(uint64) (func(uint64) error, error) {
        t.Fatal("pool invoked after ambiguous working reservation")
        return nil, nil
    }
    working := func(uint64) (func(uint64) error, error) {
        return func(uint64) error { return nil }, ErrWorkingCapacity
    }
    _, finish, err := ReservePreferredCustody(1, working, pool)
    if err == nil || finish != nil || IsCapacityDenial(err) {
        t.Fatalf("ambiguous grant treated as clean denial: %v", err)
    }
}
