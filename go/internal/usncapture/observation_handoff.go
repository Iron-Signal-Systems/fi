// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import (
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strconv"
)

// ReadCommittedObservationGroup is the read-only side of the independent
// governed observation handoff. The caller supplies its own durable cursor,
// initially derived from the verified source bootstrap anchor. It must not
// derive that initial cursor from the current processing or capture head.
//
// This does not open a Store, acquire its owner lock, repair peer state,
// release spool members, or move any cursor. A group is eligible only after
// the source owner's entire processed cursor transition is durable. Receipt
// membership and original segment bytes are independently checked. The
// caller must persist its observation proof in its own writer namespace.
func ReadCommittedObservationGroup(dir string, next Cursor) ([]Segment, error) {
	if !filepath.IsAbs(dir) {
		return nil, errors.New("FI observation source path must be absolute")
	}
	if err := validateCursor(next); err != nil {
		return nil, err
	}
	// Read processed first. The capture cursor can only advance afterward
	// within the same epoch, so an older processed snapshot is safe.
	processed, err := readCursor(filepath.Join(dir, processedName))
	if err != nil {
		return nil, err
	}
	capture, err := readCursor(filepath.Join(dir, captureName))
	if err != nil {
		return nil, err
	}
	if !sameIdentity(next, processed) || !sameIdentity(next, capture) {
		return nil, fmt.Errorf("%w: observation source epoch differs", ErrConflict)
	}
	start, _ := strconv.ParseUint(next.NextUSN, 10, 64)
	committed, _ := strconv.ParseUint(processed.NextUSN, 10, 64)
	captured, _ := strconv.ParseUint(capture.NextUSN, 10, 64)
	if start > committed || committed > captured {
		return nil, fmt.Errorf("%w: observation/source cursor order", ErrConflict)
	}
	if start == committed {
		return nil, nil
	}
	var receipt groupReceipt
	if err := readGroupJSON(groupReceiptPath(dir, next.NextUSN), &receipt); err != nil {
		return nil, fmt.Errorf("read committed observation group at %s: %w", next.NextUSN, err)
	}
	if err := validateGroupReceipt(receipt, next); err != nil {
		return nil, err
	}
	var intent groupIntent
	if err := readGroupJSON(groupIntentPath(dir, next.NextUSN), &intent); err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(intent, receipt.Intent) {
		return nil, fmt.Errorf("%w: observation group intent differs from receipt", ErrCorrupt)
	}
	// Use processed, not capture, as the upper boundary. A receipt written
	// before cursor replacement does not grant observation admission.
	return readExactGroupSegments(dir, next, processed, intent)
}
