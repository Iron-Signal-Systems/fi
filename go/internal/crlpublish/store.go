// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.
package crlpublish

import (
 "crypto/sha256"
 "crypto/x509"
 "fmt"
)

// StoreName identifies the exact pinned issuing certificate, not its display
// name. Consumers of the same issuer share one atomic CRL file.
func StoreName(issuer *x509.Certificate) string {
 return fmt.Sprintf("%x.crl.pem",sha256.Sum256(issuer.Raw))
}
