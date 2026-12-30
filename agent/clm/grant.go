package clm

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Body types. A verifier always states which type it expects.
const (
	GrantType       = "quarkshield.clm.grant"
	EnrollmentType  = "quarkshield.clm.enrollment"
	ApproverKeyType = "quarkshield.clm.approver_key"
)

// MaxGrantLifetime is the longest a grant may run from the moment it is accepted.
const MaxGrantLifetime = 400 * 24 * time.Hour

var (
	hex64Re  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	idRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)
	tenantRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,99}$`)
	// The last label must start with a letter, which keeps IP addresses out.
	dnsNameRe = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)
	urlRe     = regexp.MustCompile(`^https://[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]{0,512})?$`)
	addressRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?|\[::1\]):([0-9]{1,5})$`)
	timeRe    = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
	clockRe   = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	fracRe    = regexp.MustCompile(`^0\.[0-9]{1,6}$`)
	hostRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)
	labelRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,63}$`)
)

// Actions a grant may name. The helper has a fixed built-in behavior for each one;
// a grant or job can never supply a command.
var targetActions = []string{"nginx.reload", "apache.reload", "none"}

var weekdays = []string{"MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN"}

// The two kinds of grant. A certificate grant lets CLM renew one certificate. A key
// exchange grant lets the helper set the TLS key exchange groups of one listener. Each
// kind has its own fields, so one can never be read as the other.
const (
	KindCertificate = "certificate"
	KindKeyExchange = "key_exchange"
)

// Key exchange profiles a grant may name, and what it may say about clients that offer
// only classical groups.
var (
	kexProfiles  = []string{"kex-cnsa2", "kex-hybrid-default"}
	kexClassical = []string{"allowed", "refused"}
	// The helper writes a directive only for web servers it can check afterwards.
	kexActions = []string{"nginx.reload"}
)

// GrantKex is the key exchange a key exchange grant asks for.
type GrantKex struct {
	Profile string
	// ClassicalClients is "allowed" when clients without hybrid key exchange must still
	// connect, and "refused" when they must not.
	ClassicalClients string
}

// Grant states exactly what CLM may do for one certificate on one service, or, for a
// key exchange grant, for the key exchange of one listener.
type Grant struct {
	Kind string
	// Kex and MaxChangesPerSevenDays are set for a key exchange grant only.
	Kex                    GrantKex
	MaxChangesPerSevenDays int
	Version                int
	GrantID                string
	Tenant                 string
	BindingID              string
	DeviceKeySHA256        string
	RunnerKeySHA256        []string
	Names                  []string
	CA                     GrantCA
	CryptoProfile          string
	NewKeyEachRenewal      bool
	Target                 GrantTarget
	Renewal                GrantRenewal
	Windows                []MaintenanceWindow
	ExpiresAt              time.Time

	// BodySHA256 identifies the exact signed bytes this grant was read from.
	BodySHA256 string
}

type GrantCA struct {
	Connector       string
	DirectoryURL    string
	BackupConnector string // empty when none
}

type GrantTarget struct {
	Action        string
	VerifyAddress string
	VerifySNI     string
}

type GrantRenewal struct {
	UseARI                bool
	FallbackFraction      string // decimal text, for example "0.33"
	MaxOrdersPerSevenDays int
}

type MaintenanceWindow struct {
	Days     []string
	StartUTC string
	EndUTC   string
}

func parseTime(f fields, k string) (time.Time, error) {
	s, err := f.str(k, timeRe)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s must be a UTC time such as 2027-12-16T00:00:00Z", f.path(k))
	}
	t, err := time.Parse("2006-01-02T15:04:05Z", s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s is not a real date", f.path(k))
	}
	return t, nil
}

func validPort(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == s
}

func hexList(f fields, k string, min, max int) ([]string, error) {
	raw, err := f.list(k, min, max)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, e := range raw {
		s, ok := e.(string)
		if !ok || !hex64Re.MatchString(s) || seen[s] {
			return nil, fmt.Errorf("%s must hold distinct SHA-256 key thumbprints", f.path(k))
		}
		seen[s] = true
		out = append(out, s)
	}
	return out, nil
}

// NameCovers reports whether a granted name (exact or one-label wildcard) covers host.
func NameCovers(granted, host string) bool {
	if granted == host {
		return true
	}
	if strings.HasPrefix(granted, "*.") {
		dot := strings.IndexByte(host, '.')
		return dot > 0 && host[dot:] == granted[1:]
	}
	return false
}

// parseGrantNames reads the host names a grant covers.
func parseGrantNames(f fields) ([]string, error) {
	names, err := f.list("names", 1, 100)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(names))
	for _, e := range names {
		s, ok := e.(string)
		if !ok || len(s) > 253 || !dnsNameRe.MatchString(s) || seen[s] {
			return nil, errors.New("grant.names must hold distinct lowercase DNS names")
		}
		seen[s] = true
		out = append(out, s)
	}
	return out, nil
}

// parseGrantTarget reads what the helper does on the host and where it checks the
// result. g.Names must be set already.
func parseGrantTarget(f fields, g *Grant, actions []string) error {
	target, err := objectAt("grant.target", f.m["target"], "action", "verify")
	if err != nil {
		return err
	}
	if g.Target.Action, err = target.oneOf("action", actions...); err != nil {
		return err
	}
	verify, err := objectAt("grant.target.verify", target.m["verify"], "address", "sni")
	if err != nil {
		return err
	}
	if g.Target.VerifyAddress, err = verify.str("address", addressRe); err != nil {
		return err
	}
	if m := addressRe.FindStringSubmatch(g.Target.VerifyAddress); !validPort(m[3]) {
		return errors.New("grant.target.verify.address has a value that is not allowed")
	}
	if g.Target.VerifySNI, err = verify.str("sni", dnsNameRe); err != nil {
		return err
	}
	covered := false
	for _, n := range g.Names {
		covered = covered || NameCovers(n, g.Target.VerifySNI)
	}
	if strings.HasPrefix(g.Target.VerifySNI, "*.") || !covered {
		return errors.New("grant.target.verify.sni must be a host name covered by grant.names")
	}
	return nil
}

// parseGrantWindows reads the times at which the helper may change the host.
func parseGrantWindows(f fields) ([]MaintenanceWindow, error) {
	windows, err := f.list("maintenance_windows", 0, 14)
	if err != nil {
		return nil, err
	}
	var out []MaintenanceWindow
	for i, w := range windows {
		wf, err := objectAt(fmt.Sprintf("grant.maintenance_windows[%d]", i), w, "days", "start_utc", "end_utc")
		if err != nil {
			return nil, err
		}
		days, err := wf.list("days", 1, 7)
		if err != nil {
			return nil, err
		}
		var mw MaintenanceWindow
		daySeen := map[string]bool{}
		for _, d := range days {
			s, _ := d.(string)
			known := false
			for _, wd := range weekdays {
				known = known || wd == s
			}
			if !known || daySeen[s] {
				return nil, fmt.Errorf("%s must hold distinct days from MON to SUN", wf.path("days"))
			}
			daySeen[s] = true
			mw.Days = append(mw.Days, s)
		}
		if mw.StartUTC, err = wf.str("start_utc", clockRe); err != nil {
			return nil, err
		}
		if mw.EndUTC, err = wf.str("end_utc", clockRe); err != nil {
			return nil, err
		}
		if mw.StartUTC == mw.EndUTC {
			return nil, fmt.Errorf("%s must differ from the start", wf.path("end_utc"))
		}
		out = append(out, mw)
	}
	return out, nil
}

// parseKexGrant reads a key exchange grant. It has no certificate authority, no runner
// and no renewal rule: the helper alone changes one setting of one listener.
func parseKexGrant(obj map[string]interface{}, body []byte) (*Grant, error) {
	f, err := objectAt("grant", obj, "type", "kind", "version", "grant_id", "tenant", "binding_id",
		"device_key_sha256", "names", "key_exchange", "target", "max_changes_per_7_days", "maintenance_windows", "expires_at")
	if err != nil {
		return nil, err
	}
	g := &Grant{Kind: KindKeyExchange, BodySHA256: SHA256Hex(body)}
	if _, err = f.oneOf("type", GrantType); err != nil {
		return nil, err
	}
	if g.Version, err = f.integer("version", 1, 999999999); err != nil {
		return nil, err
	}
	if g.GrantID, err = f.str("grant_id", idRe); err != nil {
		return nil, err
	}
	if g.Tenant, err = f.str("tenant", tenantRe); err != nil {
		return nil, err
	}
	if g.BindingID, err = f.str("binding_id", idRe); err != nil {
		return nil, err
	}
	if g.DeviceKeySHA256, err = f.str("device_key_sha256", hex64Re); err != nil {
		return nil, err
	}
	// The setting applies to a whole listener, so the grant names every host name on it.
	if g.Names, err = parseGrantNames(f); err != nil {
		return nil, err
	}
	kx, err := objectAt("grant.key_exchange", f.m["key_exchange"], "profile", "classical_clients")
	if err != nil {
		return nil, err
	}
	if g.Kex.Profile, err = kx.oneOf("profile", kexProfiles...); err != nil {
		return nil, err
	}
	if g.Kex.ClassicalClients, err = kx.oneOf("classical_clients", kexClassical...); err != nil {
		return nil, err
	}
	if err = parseGrantTarget(f, g, kexActions); err != nil {
		return nil, err
	}
	if g.MaxChangesPerSevenDays, err = f.integer("max_changes_per_7_days", 1, 20); err != nil {
		return nil, err
	}
	if g.Windows, err = parseGrantWindows(f); err != nil {
		return nil, err
	}
	if g.ExpiresAt, err = parseTime(f, "expires_at"); err != nil {
		return nil, err
	}
	return g, nil
}

// ParseGrant validates a grant body. The body must already be verified as signed.
func ParseGrant(body []byte) (*Grant, error) {
	obj, err := ParseCanonical(body)
	if err != nil {
		return nil, err
	}
	// The kind decides which fields the grant must have, so it is read first.
	if obj["kind"] == KindKeyExchange {
		return parseKexGrant(obj, body)
	}
	f, err := objectAt("grant", obj, "type", "kind", "version", "grant_id", "tenant", "binding_id",
		"device_key_sha256", "runner_key_sha256", "names", "ca", "crypto_profile", "new_key_each_renewal",
		"target", "renewal", "maintenance_windows", "expires_at")
	if err != nil {
		return nil, err
	}
	g := &Grant{Kind: KindCertificate, BodySHA256: SHA256Hex(body)}
	if _, err = f.oneOf("type", GrantType); err != nil {
		return nil, err
	}
	if _, err = f.oneOf("kind", KindCertificate, KindKeyExchange); err != nil {
		return nil, err
	}
	if g.Version, err = f.integer("version", 1, 999999999); err != nil {
		return nil, err
	}
	if g.GrantID, err = f.str("grant_id", idRe); err != nil {
		return nil, err
	}
	if g.Tenant, err = f.str("tenant", tenantRe); err != nil {
		return nil, err
	}
	if g.BindingID, err = f.str("binding_id", idRe); err != nil {
		return nil, err
	}
	if g.DeviceKeySHA256, err = f.str("device_key_sha256", hex64Re); err != nil {
		return nil, err
	}
	if g.RunnerKeySHA256, err = hexList(f, "runner_key_sha256", 1, 8); err != nil {
		return nil, err
	}

	if g.Names, err = parseGrantNames(f); err != nil {
		return nil, err
	}

	ca, err := objectAt("grant.ca", f.m["ca"], "connector", "directory_url", "backup_connector")
	if err != nil {
		return nil, err
	}
	if g.CA.Connector, err = ca.str("connector", idRe); err != nil {
		return nil, err
	}
	if g.CA.DirectoryURL, err = ca.str("directory_url", urlRe); err != nil {
		return nil, err
	}
	if m := urlRe.FindStringSubmatch(g.CA.DirectoryURL); m[2] != "" && !validPort(m[2][1:]) {
		return nil, errors.New("grant.ca.directory_url has a value that is not allowed")
	}
	if ca.m["backup_connector"] != nil {
		if g.CA.BackupConnector, err = ca.str("backup_connector", idRe); err != nil {
			return nil, err
		}
		if g.CA.BackupConnector == g.CA.Connector {
			return nil, errors.New("grant.ca.backup_connector must differ from the connector")
		}
	}

	if g.CryptoProfile, err = f.str("crypto_profile", idRe); err != nil {
		return nil, err
	}
	if g.NewKeyEachRenewal, err = f.boolean("new_key_each_renewal"); err != nil {
		return nil, err
	}

	if err = parseGrantTarget(f, g, targetActions); err != nil {
		return nil, err
	}

	renewal, err := objectAt("grant.renewal", f.m["renewal"], "use_ari", "fallback_lifetime_fraction_remaining", "max_orders_per_7_days")
	if err != nil {
		return nil, err
	}
	if g.Renewal.UseARI, err = renewal.boolean("use_ari"); err != nil {
		return nil, err
	}
	frac, ok := renewal.m["fallback_lifetime_fraction_remaining"].(json.Number)
	if !ok || !fracRe.MatchString(string(frac)) || string(frac) < "0.1" || string(frac) > "0.9" {
		return nil, errors.New("grant.renewal.fallback_lifetime_fraction_remaining must be from 0.1 to 0.9")
	}
	g.Renewal.FallbackFraction = string(frac)
	if g.Renewal.MaxOrdersPerSevenDays, err = renewal.integer("max_orders_per_7_days", 1, 20); err != nil {
		return nil, err
	}

	if g.Windows, err = parseGrantWindows(f); err != nil {
		return nil, err
	}

	if g.ExpiresAt, err = parseTime(f, "expires_at"); err != nil {
		return nil, err
	}
	return g, nil
}

// VerifyGrant checks the signature with the pinned approver key, then the grant rules.
func VerifyGrant(s Signed, approver ed25519.PublicKey) (*Grant, error) {
	body, err := s.Verify(approver)
	if err != nil {
		return nil, err
	}
	return ParseGrant(body)
}

// CheckTime refuses a grant that has expired or runs longer than MaxGrantLifetime.
func (g *Grant) CheckTime(now time.Time) error {
	if !g.ExpiresAt.After(now) {
		return errors.New("the grant has expired")
	}
	if g.ExpiresAt.Sub(now) > MaxGrantLifetime {
		return errors.New("the grant runs for more than 400 days")
	}
	return nil
}

// AuthorizesDevice reports whether the grant names this device, in this role, for
// this tenant. A helper or runner calls it with its own key thumbprint.
func (g *Grant) AuthorizesDevice(tenant, role, keySHA256 string) error {
	if g.Tenant != tenant {
		return errors.New("the grant is for a different tenant")
	}
	switch role {
	case "helper":
		if g.DeviceKeySHA256 == keySHA256 {
			return nil
		}
	case "runner":
		for _, k := range g.RunnerKeySHA256 {
			if k == keySHA256 {
				return nil
			}
		}
	}
	if role == "runner" && g.Kind == KindKeyExchange {
		return errors.New("a key exchange grant names no runner")
	}
	return errors.New("the grant does not name this device")
}

// GrantRecord is what a verifier remembers about the last grant it accepted for a binding.
type GrantRecord struct {
	Version    int
	BodySHA256 string
	// Kind of the grant on record. Empty means a certificate grant, for records written
	// before key exchange grants existed.
	Kind string
}

// CheckSuccession refuses a replayed grant. A newer version replaces the one on
// record. The same version is accepted only when it is the same signed bytes.
func (g *Grant) CheckSuccession(last *GrantRecord) error {
	if last == nil {
		return nil
	}
	// A binding is for a certificate or for a key exchange, for good. A new version
	// cannot turn one into the other.
	lastKind := last.Kind
	if lastKind == "" {
		lastKind = KindCertificate
	}
	if g.Kind != lastKind {
		return fmt.Errorf("the binding has a %s grant on record, and a %s grant was presented for it; use a binding of its own", lastKind, g.Kind)
	}
	if g.Version > last.Version {
		return nil
	}
	if g.Version == last.Version && g.BodySHA256 == last.BodySHA256 {
		return nil
	}
	if g.Version == last.Version {
		return errors.New("a different grant already uses this version number")
	}
	return fmt.Errorf("an older grant (version %d) was presented after version %d", g.Version, last.Version)
}

// Body returns the canonical bytes to sign for this grant.
func (g *Grant) Body() ([]byte, error) {
	windows := make([]interface{}, 0, len(g.Windows))
	for _, w := range g.Windows {
		windows = append(windows, map[string]interface{}{"days": w.Days, "start_utc": w.StartUTC, "end_utc": w.EndUTC})
	}
	var backup interface{}
	if g.CA.BackupConnector != "" {
		backup = g.CA.BackupConnector
	}
	if g.Kind == KindKeyExchange {
		return Canonical(map[string]interface{}{
			"type": GrantType, "kind": KindKeyExchange, "version": g.Version, "grant_id": g.GrantID,
			"tenant": g.Tenant, "binding_id": g.BindingID, "device_key_sha256": g.DeviceKeySHA256,
			"names":        g.Names,
			"key_exchange": map[string]interface{}{"profile": g.Kex.Profile, "classical_clients": g.Kex.ClassicalClients},
			"target": map[string]interface{}{"action": g.Target.Action,
				"verify": map[string]interface{}{"address": g.Target.VerifyAddress, "sni": g.Target.VerifySNI}},
			"max_changes_per_7_days": g.MaxChangesPerSevenDays,
			"maintenance_windows":    windows,
			"expires_at":             g.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z"),
		})
	}
	return Canonical(map[string]interface{}{
		"type": GrantType, "kind": KindCertificate, "version": g.Version, "grant_id": g.GrantID,
		"tenant": g.Tenant, "binding_id": g.BindingID, "device_key_sha256": g.DeviceKeySHA256,
		"runner_key_sha256": g.RunnerKeySHA256, "names": g.Names,
		"ca":             map[string]interface{}{"connector": g.CA.Connector, "directory_url": g.CA.DirectoryURL, "backup_connector": backup},
		"crypto_profile": g.CryptoProfile, "new_key_each_renewal": g.NewKeyEachRenewal,
		"target": map[string]interface{}{"action": g.Target.Action,
			"verify": map[string]interface{}{"address": g.Target.VerifyAddress, "sni": g.Target.VerifySNI}},
		"renewal": map[string]interface{}{"use_ari": g.Renewal.UseARI,
			"fallback_lifetime_fraction_remaining": json.Number(g.Renewal.FallbackFraction),
			"max_orders_per_7_days":                g.Renewal.MaxOrdersPerSevenDays},
		"maintenance_windows": windows,
		"expires_at":          g.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z"),
	})
}
