// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.

//go:build windows

package install

import (
    "crypto/rand"
    "crypto/rsa"
    "crypto/x509/pkix"
    "time"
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
    noConstraints := makeLeaf()
    noConstraints.BasicConstraintsValid = false
    if err := validateCRLAPIServerRole(noConstraints, name, evidence); err != nil { t.Fatalf("valid end entity without optional Basic Constraints: %v",err) }
    for _, tc := range []struct{
        name string
        change func(*x509.Certificate)
    }{
        {"wildcard", func(c *x509.Certificate){ c.DNSNames = []string{"*.example.org"} }},
        {"extra DNS name", func(c *x509.Certificate){ c.DNSNames = append(c.DNSNames, "other.example.org") }},
        {"client role", func(c *x509.Certificate){ c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageClientAuth) }},
        {"CA", func(c *x509.Certificate){ c.IsCA = true }},
        {"key encipherment", func(c *x509.Certificate){ c.KeyUsage |= x509.KeyUsageKeyEncipherment }},
        {"CA without basic constraints", func(c *x509.Certificate){ c.BasicConstraintsValid = false; c.IsCA = true }},
        {"certificate signing", func(c *x509.Certificate){ c.KeyUsage |= x509.KeyUsageCertSign }},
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


// Exercise real DER parsing, not just manually constructed Go certificate
// structs. An AD CS style signing-only TLS leaf may omit Basic Constraints.
func TestCRLAPIRoleAcceptsDEREndEntityWithoutBasicConstraints(t *testing.T){
    key,err:=rsa.GenerateKey(rand.Reader,3072)
    if err!=nil{t.Fatal(err)}
    now:=time.Now()
    const dns="server.example.org"
    template:=&x509.Certificate{
        SerialNumber:big.NewInt(1),
        Subject:pkix.Name{CommonName:dns},
        NotBefore:now.Add(-time.Hour),NotAfter:now.Add(time.Hour),
        KeyUsage:x509.KeyUsageDigitalSignature,
        ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
        DNSNames:[]string{dns},
    }
    for _,explicit:=range []bool{false,true}{
        template.BasicConstraintsValid=explicit
        der,err:=x509.CreateCertificate(rand.Reader,template,template,&key.PublicKey,key)
        if err!=nil{t.Fatal(err)}
        leaf,err:=x509.ParseCertificate(der)
        if err!=nil{t.Fatal(err)}
        if leaf.BasicConstraintsValid!=explicit||leaf.IsCA{t.Fatal("unexpected parsed Basic Constraints")}
        if err:=validateCRLAPIServerRole(leaf,dns);err!=nil{t.Fatalf("explicit=%t: %v",explicit,err)}
    }
}
