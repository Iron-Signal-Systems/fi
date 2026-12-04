// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.
package crlpublish

import (
 "crypto/rsa"
 "crypto/x509"
 "errors"
 "fmt"
 "strings"
)

// ValidateHTTPSLeaf is the shared installer/runtime contract for a dedicated
// non-CA TLS identity issued by the existing FI certificate template.
func ValidateHTTPSLeaf(leaf *x509.Certificate,sourceID string)error{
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
    return nil
}
