// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package releaselab

import (
    "crypto/sha256"
    "crypto/x509"
    "os"
    "path/filepath"
    "testing"
    "time"
)

func TestRefreshDevelopmentSigningCRLRetainsIssuerAndIsIdempotent(t *testing.T) {
    dir := filepath.Join(t.TempDir(), "keys")
    if _, err := Initialize(dir); err != nil {
        t.Fatal(err)
    }
    rootPath := filepath.Join(dir, CodeSigningRootCertFileName)
    keyPath := filepath.Join(dir, CodeSigningRootKeyFileName)
    crlPath := filepath.Join(dir, CodeSigningCRLFileName)
    rootBefore, err := os.ReadFile(rootPath)
    if err != nil { t.Fatal(err) }
    keyBefore, err := os.ReadFile(keyPath)
    if err != nil { t.Fatal(err) }
    crlBefore, err := os.ReadFile(crlPath)
    if err != nil { t.Fatal(err) }
    original, err := x509.ParseRevocationList(crlBefore)
    if err != nil { t.Fatal(err) }
    // Test at the date after the initial 30-day CRL has expired, without
    // altering the wall clock or ever minting a new issuer.
    simulated := original.NextUpdate.Add(2 * time.Hour)
    renewed, err := refreshDevelopmentSigningCRLAt(dir, simulated)
    if err != nil { t.Fatal(err) }
    if !renewed.Changed || renewed.OldSHA256 == renewed.NewSHA256 {
        t.Fatalf("expected updated signed CRL only: %+v", renewed)
    }
    rootAfter, err := os.ReadFile(rootPath)
    if err != nil { t.Fatal(err) }
    keyAfter, err := os.ReadFile(keyPath)
    if err != nil { t.Fatal(err) }
    if sha256.Sum256(rootBefore) != sha256.Sum256(rootAfter) ||
       sha256.Sum256(keyBefore) != sha256.Sum256(keyAfter) {
        t.Fatal("renewal modified issuer certificate or signing private key")
    }
    saved, err := os.ReadFile(renewed.BackupPath)
    if err != nil { t.Fatal(err) }
    if sha256.Sum256(crlBefore) != sha256.Sum256(saved) {
        t.Fatal("old signed CRL backup is not byte-identical")
    }
    cert, err := x509.ParseCertificate(rootAfter)
    if err != nil { t.Fatal(err) }
    refreshedBytes, err := os.ReadFile(crlPath)
    if err != nil { t.Fatal(err) }
    newCRL, err := x509.ParseRevocationList(refreshedBytes)
    if err != nil { t.Fatal(err) }
    if err := newCRL.CheckSignatureFrom(cert); err != nil { t.Fatal(err) }
    if newCRL.Number.Cmp(original.Number) <= 0 ||
       !newCRL.NextUpdate.After(simulated) ||
       len(newCRL.RevokedCertificateEntries) != len(original.RevokedCertificateEntries) {
        t.Fatal("new CRL did not preserve issuer/monotonic number and validity")
    }
    repeated, err := refreshDevelopmentSigningCRLAt(dir, simulated)
    if err != nil { t.Fatal(err) }
    if repeated.Changed || repeated.NewSHA256 != renewed.NewSHA256 {
        t.Fatalf("repeat refresh unexpectedly changed valid CRL: %+v", repeated)
    }
}
