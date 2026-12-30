package clm

// The key exchange handshakes run OUTSIDE FIPS 140-3 mode.
//
// The helper's own cryptography runs in FIPS mode when it is built that way. The
// handshakes of the key exchange check are the exception. Their job is to MEASURE a
// listener, including what it must no longer accept: a client that offers only X25519.
// In FIPS mode crypto/tls leaves X25519 out of what it offers without saying so, so a
// listener that still takes X25519-only clients would look as if it refused classical
// clients. A handshake here carries public data only and protects nothing of the
// helper's.
//
// So when this process is in FIPS mode, each handshake runs in a short-lived child
// process of the same program, started with GODEBUG=fips140=off:
//
//	parent (FIPS mode)                         child (fips140=off)
//	  request JSON on stdin   ───────────────▶   one handshake
//	  result JSON on stdout   ◀───────────────   exit
//
// The child gets the public target only (address, server name, groups to offer). Its
// environment is built from a short allow-list, so nothing else in the helper's
// environment reaches it. It reads no file of the helper's. A child that finds itself
// still in FIPS mode measures nothing and says so, and never starts another child.
//
// When the handshake cannot be run this way, the result is "no answer", never
// "declined": a check can fail for that reason but cannot pass.
//
// The agent's TLS prober follows the same design (agent/probe_isolation.go).

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	// KexProbeChildFlag is the only argument of the child process. A program that uses
	// ApplyKex, VerifyKex or KexStatus must hand over to KexProbeChildMain when it is
	// started with exactly this argument, before it does anything else.
	KexProbeChildFlag = "--kex-probe-child"

	// kexProbeChildMarker is set in the child's environment. A process that carries it
	// never starts another child.
	kexProbeChildMarker = "QUARKSHIELD_KEX_PROBE_CHILD"

	kexProbeChildTimeout = 10 * time.Second
)

// kexProbeChildEnvAllow lists every variable the child may inherit. GODEBUG and the
// marker are added by kexProbeChildEnviron. The handshake dials directly and honours
// no proxy variables, so none are passed.
var kexProbeChildEnvAllow = []string{
	"PATH",
	"HOME", "USERPROFILE",
	"SystemRoot", // Windows needs it to open sockets
	"TMP", "TEMP", "TMPDIR",
}

type kexProbeChildRequest struct {
	Address string   `json:"address"`
	SNI     string   `json:"sni"`
	Groups  []uint16 `json:"groups"`
}

type kexProbeChildResponse struct {
	Connected bool   `json:"connected"`
	Group     uint16 `json:"group,omitempty"`
	Refused   bool   `json:"refused"`
	Error     string `json:"error,omitempty"`
	// NotRun is set when the child made no handshake at all.
	NotRun bool `json:"not_run,omitempty"`
}

// kexProbeInChild reports whether handshakes must leave this process. A variable so a
// test can use the child in a build without FIPS mode.
var kexProbeInChild = fips140.Enabled

// kexProbeChildExecutable names the program to start as the child.
var kexProbeChildExecutable = os.Executable

// ProbeKex connects to the listener offering only the given key exchange groups and
// says which one was negotiated. Trust is not checked: only the key exchange is.
func ProbeKex(ctx context.Context, address, sni string, groups []tls.CurveID) KexProbe {
	if !kexProbeInChild() {
		return probeKexInProcess(ctx, address, sni, groups)
	}
	return probeKexInChild(ctx, address, sni, groups)
}

// kexProbeChildGodebug returns the parent's GODEBUG with fips140 forced off and every
// other setting kept.
func kexProbeChildGodebug(current string) string {
	kept := []string{}
	for _, kv := range strings.Split(current, ",") {
		kv = strings.TrimSpace(kv)
		if kv == "" || strings.HasPrefix(kv, "fips140=") {
			continue
		}
		kept = append(kept, kv)
	}
	return strings.Join(append(kept, "fips140=off"), ",")
}

// kexProbeChildEnviron builds the child's whole environment from the allow-list.
func kexProbeChildEnviron(lookup func(string) (string, bool)) []string {
	env := []string{}
	for _, name := range kexProbeChildEnvAllow {
		if v, ok := lookup(name); ok {
			env = append(env, name+"="+v)
		}
	}
	godebug, _ := lookup("GODEBUG")
	return append(env, "GODEBUG="+kexProbeChildGodebug(godebug), kexProbeChildMarker+"=1")
}

// probeKexInChild runs one handshake in a child process outside FIPS mode.
func probeKexInChild(ctx context.Context, address, sni string, groups []tls.CurveID) KexProbe {
	notRun := func(format string, a ...any) KexProbe {
		return KexProbe{Err: fmt.Errorf("the handshake could not be run outside FIPS mode: "+format, a...)}
	}
	if os.Getenv(kexProbeChildMarker) != "" {
		return notRun("the probe process is still in FIPS mode")
	}
	exe, err := kexProbeChildExecutable()
	if err != nil {
		return notRun("%v", err)
	}
	req := kexProbeChildRequest{Address: address, SNI: sni}
	for _, g := range groups {
		req.Groups = append(req.Groups, uint16(g))
	}
	in, err := json.Marshal(req)
	if err != nil {
		return notRun("%v", err)
	}
	ctx, cancel := context.WithTimeout(ctx, kexProbeChildTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, KexProbeChildFlag)
	cmd.Env = kexProbeChildEnviron(os.LookupEnv)
	cmd.Stdin = bytes.NewReader(in)
	out, err := cmd.Output()
	if err != nil {
		return notRun("the probe process failed: %v", err)
	}
	var resp kexProbeChildResponse
	dec := json.NewDecoder(bytes.NewReader(out))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&resp); err != nil {
		return notRun("unreadable result from the probe process")
	}
	switch {
	case resp.NotRun:
		return notRun("%s", resp.Error)
	case resp.Connected:
		// The child must have negotiated one of the groups it was told to offer.
		for _, g := range groups {
			if uint16(g) == resp.Group {
				return KexProbe{Connected: true, Group: g}
			}
		}
		return notRun("the probe process reported a group that was not offered")
	}
	p := KexProbe{Refused: resp.Refused, Err: errors.New(resp.Error)}
	if resp.Error == "" {
		p.Err = errors.New("no handshake")
	}
	return p
}

// KexProbeChildMain is the child process: one request in, one response out. It returns
// the exit status. It must run before anything else in main, so it reads no file.
func KexProbeChildMain(stdin io.Reader, stdout io.Writer) int {
	var resp kexProbeChildResponse
	var req kexProbeChildRequest
	switch err := json.NewDecoder(io.LimitReader(stdin, 1<<16)).Decode(&req); {
	case err != nil || req.Address == "" || len(req.Groups) == 0 || len(req.Groups) > 16:
		resp = kexProbeChildResponse{NotRun: true, Error: "unreadable request"}
	case fips140.Enabled():
		// Never measure from inside FIPS mode, and never start another process to try.
		resp = kexProbeChildResponse{NotRun: true, Error: "the probe process is still in FIPS mode"}
	default:
		groups := make([]tls.CurveID, 0, len(req.Groups))
		for _, g := range req.Groups {
			groups = append(groups, tls.CurveID(g))
		}
		p := probeKexInProcess(context.Background(), req.Address, req.SNI, groups)
		resp = kexProbeChildResponse{Connected: p.Connected, Group: uint16(p.Group), Refused: p.Refused}
		if p.Err != nil {
			resp.Error = p.Err.Error()
		}
	}
	if err := json.NewEncoder(stdout).Encode(resp); err != nil {
		return 1
	}
	return 0
}
