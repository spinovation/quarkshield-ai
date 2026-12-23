//go:build go1.27

package main

import (
	"crypto/mldsa"
	"testing"
)

func TestProbeEndpoint_postQuantumLeaf(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	f := probeChain(t, makeCert(t, "pq.test", key, nil, forLoopback))[0]
	checkFinding(t, f, want{"network_probe", "ML-DSA-65", 0, "secure", false})
	if f.Name != "pq.test (Self-signed Leaf)" || f.QuantumThreat != "Post-Quantum Secure" || f.Recommendation != postQuantumRecommendation {
		t.Errorf("finding %+v", f)
	}
}
