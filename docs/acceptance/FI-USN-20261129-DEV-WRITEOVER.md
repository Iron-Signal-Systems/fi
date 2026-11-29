## FI Windows development fresh writeover (ISS-FS-22B)

Effective on windows-usn only. This is NOT a product upgrade. When an existing
FI installation is discovered, the native signed installer reads its existing
version-1.1 fi.conf by default or the complete supplied -config file. It
validates the chosen configuration's active NTFS source/writer isolation
**before deletion**. In particular, the old 22B C: plus G: governed config
must not be reused with FI durable state on C:. Supply a G:-only config for
that test; G:\FI-Test remains intact.

The installer authenticates the signed payload, inventories exact FI-owned
trees, and requires typed WRITEOVER FI consent. It stops/deletes ONLY the five
FI-owned SCM services and removes the exact FI ProgramData, Program Files,
and previously configured FI-owned persistent directories after rejecting
governed-root overlap or reparse path traversal. No AD/domain/gMSA/PKI
infrastructure, Windows user data, or governed root content is erased.
The config is staged outside the deletion roots; the installer then performs
fresh discovery and its existing whole-install approval.

A failed cleanup aborts the installation and must be diagnosed; no in-place
repair or old USN cursor import is allowed. -plan-only remains read-only.
This is a destructive development operation and requires physical acceptance
before a new signed package may be installed on 22B.
