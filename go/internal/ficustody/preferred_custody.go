// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package ficustody

import "errors"

// CustodyDestination identifies where the entire reserved transaction must
// be written. A reservation on one destination never authorizes another.
type CustodyDestination uint8

const (
    WorkingDestination CustodyDestination = iota + 1
    SpilloverDestination
)

// ReserveCustodyFunc must reserve the exact transaction peak before any
// mutation. The returned function settles actual growth exactly once.
type ReserveCustodyFunc func(uint64) (func(uint64) error, error)

// ReservePreferredCustody selects one explicitly admitted destination.
// The caller must bind each callback to its own native path and authority
// capability, and persist the selected route before any mutation. Never
// retry or switch destinations after an uncertain reservation or write.
// The authority, not this selector, enforces shared capacity and reserves.
func ReservePreferredCustody(bytes uint64, working, spillover ReserveCustodyFunc) (CustodyDestination, func(uint64) error, error) {
    if bytes == 0 || working == nil || spillover == nil {
        return 0, nil, ErrAccountingAccess
    }
    settle, err := working(bytes)
    if err == nil {
        if settle == nil { return 0, nil, ErrAccountingAccess }
        return WorkingDestination, settle, nil
    }
    if settle != nil {
        return 0, nil, errors.Join(ErrAccountingAccess, err)
    }
    if !IsCapacityDenial(err) { return 0, nil, err }
    workingErr := err
    settle, err = spillover(bytes)
    if err != nil {
        if settle != nil { return 0, nil, errors.Join(ErrAccountingAccess, err) }
        return 0, nil, errors.Join(workingErr, err)
    }
    if settle == nil { return 0, nil, ErrAccountingAccess }
    return SpilloverDestination, settle, nil
}
