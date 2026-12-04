// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.

//go:build windows

package install

import (
    "bytes"
    "crypto/rsa"
    "crypto/x509"
    "errors"
    "fmt"
    "strings"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/config"
    "github.com/Iron-Signal-Systems/fi/go/internal/crlpublish"
    "github.com/Iron-Signal-Systems/fi/go/internal/receivertrust"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/certstore"
)

// validateCRLAPIServerRole verifies the dedicated API leaf contract, never
// treating an evidence certificate or a wildcard DNS identity as an API identity.
func validateCRLAPIServerRole(leaf *x509.Certificate, sourceID string, evidence ...*x509.Certificate) error {
    if leaf == nil {
        return errors.New("CRL API certificate is unavailable")
    }
    // AD CS end-entity templates can omit Basic Constraints entirely.
    // Absence does not grant CA authority (RFC 5280 section 4.2.1.9).
    // Reject CA=true, certificate signing, and any additional KU/EKU.
    // Retain all template, DNS, key, chain and revocation checks.
    if leaf.IsCA || leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
        len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth ||
        len(leaf.UnknownExtKeyUsage) != 0 {
        return fmt.Errorf("CRL API certificate role mismatch: is_ca=%t basic_constraints_valid=%t key_usage=0x%X eku=%v unknown_eku=%v; expected non-CA digital-signature serverAuth-only leaf", leaf.IsCA, leaf.BasicConstraintsValid, uint32(leaf.KeyUsage), leaf.ExtKeyUsage, leaf.UnknownExtKeyUsage)
    }
    if sourceID == "" || strings.Contains(sourceID, "*") ||
        len(leaf.DNSNames) != 1 || !strings.EqualFold(leaf.DNSNames[0], sourceID) ||
        len(leaf.IPAddresses) != 0 || len(leaf.EmailAddresses) != 0 || len(leaf.URIs) != 0 {
        return errors.New("CRL API certificate requires the exact registered source DNS SAN only")
    }
    public, ok := leaf.PublicKey.(*rsa.PublicKey)
    if !ok || public.N == nil || public.N.BitLen() < 3072 {
        return errors.New("CRL API certificate requires an RSA key of at least 3072 bits")
    }
    if len(leaf.RawSubjectPublicKeyInfo) == 0 {
        return errors.New("CRL API certificate public-key identity unavailable")
    }
    for _, other := range evidence {
        if other == nil || len(other.RawSubjectPublicKeyInfo) == 0 {
            return errors.New("evidence certificate public-key identity unavailable")
        }
        if bytes.Equal(leaf.RawSubjectPublicKeyInfo, other.RawSubjectPublicKeyInfo) {
            return errors.New("CRL API certificate reuses an FI evidence private-key identity")
        }
    }
    return nil
}

// inspectCRLAPIIdentity is a read-only preflight for an operator-provisioned
// LocalMachine server identity. It does not enroll, change ACLs, create
// firewall rules or authorize listener activation. The approved installer
// transaction must run it before granting any key access.
func inspectCRLAPIIdentity(settings config.CRLAPISettings, sourceID string, trust config.TransportTrustConfig, now time.Time) (string, error) {
    if !settings.Configured() {
        return "", errors.New("CRL API configuration is not enabled")
    }
    if err := settings.Validate(); err != nil { return "", err }
    pin := settings.ServerCertificateSHA256
    if strings.EqualFold(pin, trust.TransportCertificateSHA256) ||
        strings.EqualFold(pin, trust.BatchSigningCertificateSHA256) {
        return "", errors.New("CRL API cannot reuse evidence certificate identity")
    }
    leaf, err := certstore.LoadLocalMachineCertificate(certstore.StoreMy, pin)
    if err != nil { return "", err }
    transport, err := certstore.LoadLocalMachineCertificate(certstore.StoreMy, trust.TransportCertificateSHA256)
    if err != nil { return "", err }
    batch, err := certstore.LoadLocalMachineCertificate(certstore.StoreMy, trust.BatchSigningCertificateSHA256)
    if err != nil { return "", err }
    if err := validateCRLAPIServerRole(leaf, sourceID, transport, batch); err != nil { return "", err }
    root, err := certstore.LoadLocalMachineCertificate(certstore.StoreRoot, trust.RootCertificateSHA256)
    if err != nil { return "", err }
    issuer, err := certstore.LoadLocalMachineCertificate(certstore.StoreCA, trust.TransportIssuerSHA256)
    if err != nil {
        issuer, err = certstore.LoadLocalMachineCertificate(certstore.StoreRoot, trust.TransportIssuerSHA256)
        if err != nil { return "", err }
    }
    if err := leaf.CheckSignatureFrom(issuer); err != nil { return "", err }
    roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
    roots.AddCert(root)
    intermediates.AddCert(issuer)
    if _, err := leaf.Verify(x509.VerifyOptions{
        Roots: roots, Intermediates: intermediates, DNSName: sourceID,
        CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
    }); err != nil { return "", err }
    crl, err := receivertrust.LoadCRL(trust.TransportCRLPath)
    if err != nil { return "", err }
    if err := crlpublish.Check(crl, issuer, now, true); err != nil { return "", err }
    if err := receivertrust.ValidateReceiverCertificateNotRevoked(leaf, crl); err != nil { return "", err }
    if err := verifyLocalMachineCNGPrivateKeyContract(pin); err != nil {
        return "", fmt.Errorf("CRL API non-exportable machine key: %w", err)
    }
    identity, err := certstore.LoadLocalMachineSigningIdentity(pin)
    if err != nil { return "", err }
    if err := identity.Close(); err != nil { return "", err }
    return machineCNGKeyFilePathForCertificateSHA256(pin)
}
