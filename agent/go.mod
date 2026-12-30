module quarkshield-scanner

go 1.25

// Releases are built with this toolchain: it carries the Go Cryptographic Module
// v1.26.0 (CMVP certificate #5581) that GOFIPS140=v1.26.0 selects.
toolchain go1.27.5

// Go 1.26 supports the two NIST-curve ML-KEM groups but leaves them off for
// modules that target an older Go version. The TLS probe needs them.
godebug tlssecpmlkem=1
