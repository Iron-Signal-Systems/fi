//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

// SHA-256 values are pinned to the original canonical SQL migration bytes.
const (
	sorPostgreSQLDatabaseMigration0001SHA256 = "f83ffb7754e22eef6230300b38ff6d1cf039791fd08f356c77efa2e30b462ebf"
	sorPostgreSQLDatabaseMigration0002SHA256 = "82050818f1424b7870a1b992b182abeb5497fe52c5a6f84d08fdefc76c496439"
	sorPostgreSQLDatabaseMigration0003SHA256 = "906dccf64eaf13a0a008bc870801beefb2d372f71574d10fe40ae5f1ba5a174c"
	sorPostgreSQLDatabaseMigration0004SHA256 = "9a2a54875828e82eed9dbbb36ddaa0b6886bdc43789f1a220f41bf40cd1460dc"
	sorPostgreSQLDatabaseMigration0005SHA256 = "687f45c9229e7c3cfd9edca51b565e17b8c3f3b9ca3d674a44787b632d438fab"
	sorPostgreSQLDatabaseMigration0006SHA256 = "0afc7fb2229062bbf91c8d749f1956cdc3f40f2257a314c8605d52f12f3d953e"
    sorPostgreSQLDatabaseMigration0007SHA256 = "1285c6e9f4aacfcf2c1d68f89182ca096c7a75d1e23f355857b5c148baf5a3d3"
    sorPostgreSQLDatabaseMigration0008SHA256 = "57ffbd5b4878bb444805570d2323ea8067f4fe2890a21c59d874d02ec1a4d2b0"
    sorPostgreSQLDatabaseMigration0009SHA256 = "855e14be3924bea29cfcb6bb1580241673e42e6e84cc263e86d34770427dff76"
    sorPostgreSQLDatabaseMigration0010SHA256 = "cbd5fa15eaf06c6fa4bbb52ed5747417a7174c7ce679553f9f2e9609cd93ef8b"
    sorPostgreSQLDatabaseMigration0011SHA256 = "bcbaa66e8ed07582846188b18462ddab7aa33d6dfa4c686016f84195aee956d1"
    sorPostgreSQLDatabaseMigration0012SHA256 = "96946ed0713d7e6a655b9eb2acb2f79285d637f768c3962287e4d4df724cf473"
    sorPostgreSQLDatabaseMigration0013SHA256 = "2c9504804b8c4576be2dd9ccbaa35274fcc3c4fcb7781b5321a828b32d505d0c"
    sorPostgreSQLDatabaseMigration0014SHA256 = "62c6e13df510409253b36ada72fdc71c69d5599ca74b1f5d9582028c703bcb7e"
    sorPostgreSQLDatabaseMigration0015SHA256 = "a1a83df03b77e5eb7d3cbf9a5281513aac7c3750a00fe0e77b59b8d4881ee4b2"
    sorPostgreSQLDatabaseMigration0016SHA256 = "79900a6555a4cb6832cc506f95b1cf3d698dbf0521b6fe71dc94115eb48e4900"
    sorPostgreSQLDatabaseMigration0017SHA256 = "c86effb89ce7605b080cdeb6e05dcd392134113aed14673e73bb5cb125164dba"
)


type sorPostgreSQLDatabaseMigrationAsset struct {
	Name   string
	SHA256 string
	SQL    string
}

func sorPostgreSQLDatabaseMigrationAssets() []sorPostgreSQLDatabaseMigrationAsset {
	return []sorPostgreSQLDatabaseMigrationAsset{
		{
			Name:   "0001_relational.sql",
			SHA256: sorPostgreSQLDatabaseMigration0001SHA256,
			SQL:    sorPostgreSQLDatabaseMigration0001Asset,
		},
		{
			Name:   "0002_source_families.sql",
			SHA256: sorPostgreSQLDatabaseMigration0002SHA256,
			SQL:    sorPostgreSQLDatabaseMigration0002Asset,
		},
		{
			Name:   "0003_usn_relational_identity.sql",
			SHA256: sorPostgreSQLDatabaseMigration0003SHA256,
			SQL:    sorPostgreSQLDatabaseMigration0003Asset,
		},
		{
			Name:   "0004_security_field_name_index.sql",
			SHA256: sorPostgreSQLDatabaseMigration0004SHA256,
			SQL:    sorPostgreSQLDatabaseMigration0004Asset,
		},
		{
			Name:   "0005_usn_capture_binding.sql",
			SHA256: sorPostgreSQLDatabaseMigration0005SHA256,
			SQL:    sorPostgreSQLDatabaseMigration0005Asset,
		},
		{
			Name:   "0006_usn_scoped_capture.sql",
			SHA256: sorPostgreSQLDatabaseMigration0006SHA256,
			SQL:    sorPostgreSQLDatabaseMigration0006Asset,
		},
        {Name: "0007_usn_selective_observation.sql",
         SHA256: sorPostgreSQLDatabaseMigration0007SHA256,
         SQL: sorPostgreSQLDatabaseMigration0007Asset},
        {Name: "0008_serverwide_ntfs_evidence.sql",
         SHA256: sorPostgreSQLDatabaseMigration0008SHA256,
         SQL: sorPostgreSQLDatabaseMigration0008Asset},
        {Name:"0009_server_baseline_receipts.sql",
         SHA256:sorPostgreSQLDatabaseMigration0009SHA256,
         SQL:sorPostgreSQLDatabaseMigration0009Asset},
        {Name:"0010_usn_custody_exclusion.sql",
         SHA256:sorPostgreSQLDatabaseMigration0010SHA256,
         SQL:sorPostgreSQLDatabaseMigration0010Asset},
        {Name:"0011_usn_source_attestation_v1.sql",
         SHA256:sorPostgreSQLDatabaseMigration0011SHA256,
         SQL:sorPostgreSQLDatabaseMigration0011Asset},
        {Name:"0012_server_baseline_delegated_coverage.sql", SHA256:sorPostgreSQLDatabaseMigration0012SHA256, SQL:sorPostgreSQLDatabaseMigration0012Asset},
        {Name:"0013_usn_multi_root_exclusion.sql", SHA256:sorPostgreSQLDatabaseMigration0013SHA256, SQL:sorPostgreSQLDatabaseMigration0013Asset},
        {Name:"0014_usn_expanded_exclusion_policy.sql", SHA256:sorPostgreSQLDatabaseMigration0014SHA256, SQL:sorPostgreSQLDatabaseMigration0014Asset},
        {Name:"0015_usn_selective_volume_binding.sql", SHA256:sorPostgreSQLDatabaseMigration0015SHA256, SQL:sorPostgreSQLDatabaseMigration0015Asset},
        {Name:"0016_redundant_ingest_indexes.sql", SHA256:sorPostgreSQLDatabaseMigration0016SHA256, SQL:sorPostgreSQLDatabaseMigration0016Asset},
        {Name:"0017_usn_scoped_history_index.sql", SHA256:sorPostgreSQLDatabaseMigration0017SHA256, SQL:sorPostgreSQLDatabaseMigration0017Asset},
	}
}
