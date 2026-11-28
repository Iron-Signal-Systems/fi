// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package releaselab

import (
    "crypto/rand"
    "crypto/rsa"
    "crypto/sha256"
    "crypto/x509"
    "encoding/hex"
    "errors"
    "fmt"
    "math/big"
    "os"
    "path/filepath"
    "strings"
    "time"
)

// DevelopmentCRLRefresh describes a signing-CRL update without issuing,
// replacing, or rotating any certificate or private key.
type DevelopmentCRLRefresh struct {
    Changed bool
    OldSHA256 string
    NewSHA256 string
    OldNextUpdate time.Time
    NewNextUpdate time.Time
    BackupPath string
}

// RefreshDevelopmentSigningCRL rotates only the signed CRL document, preserving
// all existing revocations, the issuer and its private key. It is deliberately
// separate from the production AD CS CRL and transport certificate issuer.
func RefreshDevelopmentSigningCRL(keysDirectory string) (DevelopmentCRLRefresh, error) {
    return refreshDevelopmentSigningCRLAt(keysDirectory, time.Now().UTC())
}

func refreshDevelopmentSigningCRLAt(keysDirectory string, now time.Time) (DevelopmentCRLRefresh, error) {
    var result DevelopmentCRLRefresh
    if strings.TrimSpace(keysDirectory) == "" {
        return result, errors.New("development signing keys directory is required")
    }
    now = now.UTC()
    if now.IsZero() {
        return result, errors.New("current UTC time is required")
    }
    root := filepath.Clean(keysDirectory)
    cert, err := loadCertificate(filepath.Join(root, CodeSigningRootCertFileName))
    if err != nil { return result, err }
    if !cert.IsCA || cert.KeyUsage&x509.KeyUsageCRLSign == 0 {
        return result, errors.New("existing development signing root does not authorize CRL signing")
    }
    if err := cert.CheckSignatureFrom(cert); err != nil {
        return result, fmt.Errorf("existing development signing root is not self-signed: %w", err)
    }
    if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
        return result, errors.New("existing development signing root is not currently valid")
    }
    privateKey, err := loadPrivateKey(filepath.Join(root, CodeSigningRootKeyFileName))
    if err != nil { return result, err }
    public, ok := cert.PublicKey.(*rsa.PublicKey)
    if !ok || public.E != privateKey.PublicKey.E || public.N.Cmp(privateKey.PublicKey.N) != 0 {
        return result, errors.New("existing root private key does not match the pinned root certificate")
    }

    crlPath := filepath.Join(root, CodeSigningCRLFileName)
    fileInfo, err := os.Lstat(crlPath)
    if err != nil { return result, fmt.Errorf("inspect existing development CRL: %w", err) }
    if !fileInfo.Mode().IsRegular() {
        return result, errors.New("existing development CRL is not a regular file")
    }
    oldBytes, err := os.ReadFile(crlPath)
    if err != nil { return result, fmt.Errorf("read existing development CRL: %w", err) }
    old, err := x509.ParseRevocationList(oldBytes)
    if err != nil { return result, fmt.Errorf("parse existing development CRL: %w", err) }
    if err := old.CheckSignatureFrom(cert); err != nil {
        return result, fmt.Errorf("existing development CRL issuer/signature differs: %w", err)
    }
    if old.Number == nil || old.Number.Sign() < 0 {
        return result, errors.New("existing development CRL number is invalid")
    }
    if old.ThisUpdate.After(now.Add(5 * time.Minute)) {
        return result, errors.New("existing development CRL ThisUpdate is in the future")
    }
    oldDigest := sha256.Sum256(oldBytes)
    result.OldSHA256 = strings.ToUpper(hex.EncodeToString(oldDigest[:]))
    result.NewSHA256 = result.OldSHA256
    result.OldNextUpdate = old.NextUpdate
    result.NewNextUpdate = old.NextUpdate
    // Reuse a still-current signed CRL. Don't increment the CRL number or
    // rewrite the key directory on every repeat build.
    if now.Add(7 * 24 * time.Hour).Before(old.NextUpdate) {
        return result, nil
    }
    // Preserve existing revoked certificate entries, including extensions.
    // Never reset a populated revocation list to "no revocations".
    entries := append([]x509.RevocationListEntry(nil), old.RevokedCertificateEntries...)
    nextNumber := new(big.Int).Add(old.Number, big.NewInt(1))
    next := &x509.RevocationList{
        Number: nextNumber,
        ThisUpdate: now.Add(-5 * time.Minute),
        NextUpdate: now.Add(30 * 24 * time.Hour),
        RevokedCertificateEntries: entries,
    }
    nextDER, err := x509.CreateRevocationList(rand.Reader, next, cert, privateKey)
    if err != nil { return result, fmt.Errorf("sign renewed development CRL with existing root: %w", err) }
    verified, err := x509.ParseRevocationList(nextDER)
    if err != nil { return result, err }
    if err := verified.CheckSignatureFrom(cert); err != nil {
        return result, fmt.Errorf("renewed development CRL signature validation: %w", err)
    }
    if verified.Number.Cmp(nextNumber) != 0 || len(verified.RevokedCertificateEntries) != len(entries) {
        return result, errors.New("renewed development CRL number or revoked-entry count changed")
    }
    // Leave the previous document as a permanent, non-overwritable rollback
    // artifact. No private key material is ever backed up or modified here.
    backupPath := fmt.Sprintf("%s.previous-%s", crlPath, result.OldSHA256[:16])
    if _, err := os.Lstat(backupPath); err == nil {
        return result, fmt.Errorf("prior CRL backup already exists: %s; refusing overwrite", backupPath)
    } else if !errors.Is(err, os.ErrNotExist) {
        return result, err
    }
    newPath := crlPath + ".next"
    f, err := os.OpenFile(newPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
    if err != nil { return result, fmt.Errorf("create new CRL temporary document: %w", err) }
    committed := false
    defer func() { if !committed { _ = os.Remove(newPath) } }()
    if _, err := f.Write(nextDER); err != nil { _ = f.Close(); return result, err }
    if err := f.Sync(); err != nil { _ = f.Close(); return result, err }
    if err := f.Close(); err != nil { return result, err }
    if err := os.Rename(crlPath, backupPath); err != nil {
        return result, fmt.Errorf("back up old development CRL: %w", err)
    }
    if err := os.Rename(newPath, crlPath); err != nil {
        if restoreErr := os.Rename(backupPath, crlPath); restoreErr != nil {
            return result, fmt.Errorf("activate new CRL: %v; RESTORE FAILED: %w", err, restoreErr)
        }
        return result, fmt.Errorf("activate renewed development CRL: %w", err)
    }
    committed = true
    newDigest := sha256.Sum256(nextDER)
    result.Changed = true
    result.NewSHA256 = strings.ToUpper(hex.EncodeToString(newDigest[:]))
    result.NewNextUpdate = verified.NextUpdate
    result.BackupPath = backupPath
    return result, nil
}
