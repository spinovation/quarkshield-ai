module quarkshield-scanner

go 1.25

// Go 1.26 supports the two NIST-curve ML-KEM groups but leaves them off for
// modules that target an older Go version. The TLS probe needs them.
godebug tlssecpmlkem=1
