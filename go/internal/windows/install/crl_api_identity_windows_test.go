// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.

//go:build windows

package install

import (
    "crypto/rsa"
    "crypto/x509"
    "math/big"
    "testing"
)

func TestCRLAPIServerRoleRequiresSeparateExactIdentity(t *testing.T) {
    const name = "server.example.org"
    makeLeaf := func() *x509.Certificate {
        return &x509.Certificate{
            BasicConstraintsValid: true,
            KeyUsage: x509.KeyUsageDigitalSignature,
            ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
            DNSNames: []string{name},
            PublicKey: &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 3071), E: 65537},
            RawSubjectPublicKeyInfo: []byte("dedicated-test-key"),
        }
    }
    evidence := &x509.Certificate{RawSubjectPublicKeyInfo: []byte("evidence-test-key")}
    if err := validateCRLAPIServerRole(makeLeaf(), name, evidence); err != nil { t.Fatal(err) }
    for _, tc := range []struct{
        name string
        change func(*x509.Certificate)
    }{
        {"wildcard", func(c *x509.Certificate){ c.DNSNames = []string{"*.example.org"} }},
        {"extra DNS name", func(c *x509.Certificate){ c.DNSNames = append(c.DNSNames, "other.example.org") }},
        {"client role", func(c *x509.Certificate){ c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageClientAuth) }},
        {"CA", func(c *x509.Certificate){ c.IsCA = true }},
        {"key encipherment", func(c *x509.Certificate){ c.KeyUsage |= x509.KeyUsageKeyEncipherment }},
        {"missing basic constraints", func(c *x509.Certificate){ c.BasicConstraintsValid = false }},
        {"short key", func(c *x509.Certificate){ c.PublicKey = &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 2047), E: 65537} }},
        {"evidence key reuse", func(c *x509.Certificate){ c.RawSubjectPublicKeyInfo = evidence.RawSubjectPublicKeyInfo }},
    } {
        t.Run(tc.name, func(t *testing.T){
            leaf := makeLeaf()
            tc.change(leaf)
            if err := validateCRLAPIServerRole(leaf, name, evidence); err == nil {
                t.Fatal("invalid CRL API certificate role accepted")
            }
        })
    }
}
