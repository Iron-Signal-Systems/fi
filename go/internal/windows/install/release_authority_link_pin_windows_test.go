// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//go:build windows

package install

import (
    "os"
    "strings"
    "testing"
)

// This test runs in CI with the same linker -X directive used to build
// fi-install.exe. It tests the actual linked runtime variable, not just
// the presence of the command-line argument inside Go build metadata.
func TestReleasePolicyAuthorityLinkPinFromBuild(t *testing.T) {
    pin := strings.TrimSpace(os.Getenv("FI_TEST_EXPECTED_RELEASE_POLICY_SPKI"))
    if pin == "" {
        t.Skip("explicit pinned-build test environment was not requested")
    }
    if !isSHA256Hex(pin) {
        t.Fatalf("CI expected policy authority SPKI is invalid: %q", pin)
    }
    actual := strings.TrimSpace(bootstrapReleasePolicyAuthoritySPKISHA256)
    if !strings.EqualFold(actual, pin) {
        t.Fatalf("linked installer release-policy authority SPKI=%q expected=%q", actual, pin)
    }
}
