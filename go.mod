module rmm

go 1.25.0

// Toolchain baseline: Go 1.27.4 (AlmaLinux golang package, /usr/bin/go).
// Requires golang.org/x/crypto >= v0.31 for curve25519 + hkdf.

require (
	github.com/jackc/pgx/v5 v5.13.0
	github.com/kardianos/service v1.3.0
	github.com/minio/selfupdate v0.6.0
	golang.org/x/crypto v0.31.0
	golang.org/x/sys v0.34.0
)

require (
	aead.dev/minisign v0.2.0 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.3 // indirect
	golang.org/x/sync v0.22.0 // indirect
	golang.org/x/text v0.41.0 // indirect
)
