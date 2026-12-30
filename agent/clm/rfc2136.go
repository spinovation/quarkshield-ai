package clm

// DNS updates for a name server the customer runs (BIND, Knot, PowerDNS, Infoblox and
// others): RFC 2136 dynamic update, signed with a shared TSIG key (RFC 8945).
//
// One update adds or removes exactly one TXT value. Other values at the same name are
// left alone, because the update names the value and not the whole record set.
//
// The update goes over TCP to the server runner.json names, and the reply must carry a
// valid signature made with the same key. Updates signed with Kerberos (GSS-TSIG), which
// Active Directory DNS uses for "secure only" zones, are not built.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"regexp"
	"strings"
	"time"
)

var (
	dnsServerRe  = regexp.MustCompile(`^([a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?|\[[0-9a-f:]{2,39}\]):([0-9]{1,5})$`)
	tsigKeyRe    = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_.-]{0,251}[a-z0-9_])?$`)
	tsigHashes   = map[string]func() hash.Hash{"hmac-sha256": sha256.New, "hmac-sha384": sha512.New384, "hmac-sha512": sha512.New}
	dnsRcodeText = map[int]string{1: "FORMERR (the server could not read the update)", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP (the server does not take updates)",
		5: "REFUSED (the server's policy does not allow this key to make this change)", 6: "YXDOMAIN", 7: "YXRRSET", 8: "NXRRSET",
		9: "NOTAUTH (the server is not the primary for the zone, or it did not accept the key)", 10: "NOTZONE (the name is not in the zone)"}
	tsigErrorText = map[int]string{16: "BADSIG (the secret does not match)", 17: "BADKEY (the server does not know this key name or algorithm)",
		18: "BADTIME (the clocks of the runner and the server differ too much)", 22: "BADTRUNC"}
)

const (
	dnsTypeSOA  = 6
	dnsTypeTXT  = 16
	dnsTypeTSIG = 250
	dnsClassIN  = 1
	dnsClassANY = 255
	dnsClassNON = 254
	tsigFudge   = 300
)

// RFC2136 adds and removes TXT values with signed dynamic updates.
//
// The key needs leave to add and delete TXT records at the _acme-challenge names only.
type RFC2136 struct {
	Server    string // host:port of the zone's primary server
	Zone      string // the zone's name, for example example.com
	KeyName   string
	Algorithm string // hmac-sha256 (default), hmac-sha384 or hmac-sha512
	Secret    []byte
	// Timeout is for one update. Zero means twenty seconds.
	Timeout time.Duration
	// Now replaces the clock in tests.
	Now func() time.Time
}

// readTSIGSecret reads a base64 TSIG secret from a file only its owner can read.
func readTSIGSecret(path string) ([]byte, error) {
	s, err := readSecretFile(path)
	if err != nil {
		return nil, err
	}
	secret, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(secret) < 16 {
		return nil, fmt.Errorf("%s does not hold a base64 TSIG secret of at least 16 bytes", path)
	}
	return secret, nil
}

// packName writes a DNS name in wire form, in lower case, without compression.
func packName(name string) ([]byte, error) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	out := make([]byte, 0, len(name)+2)
	if name != "" {
		for _, label := range strings.Split(name, ".") {
			if len(label) == 0 || len(label) > 63 {
				return nil, fmt.Errorf("%q is not a DNS name", name)
			}
			out = append(out, byte(len(label)))
			out = append(out, label...)
		}
	}
	out = append(out, 0)
	if len(out) > 255 {
		return nil, fmt.Errorf("%q is too long for a DNS name", name)
	}
	return out, nil
}

// readName reads an uncompressed name at off and returns it in lower-case wire form.
func readName(msg []byte, off int) (wire []byte, next int, err error) {
	start := off
	for {
		if off >= len(msg) {
			return nil, 0, errors.New("a name runs past the end of the reply")
		}
		l := int(msg[off])
		if l == 0 {
			off++
			break
		}
		if l > 63 || off+1+l > len(msg) {
			return nil, 0, errors.New("a name in the reply is compressed or damaged")
		}
		off += 1 + l
	}
	if off-start > 255 {
		return nil, 0, errors.New("a name in the reply is too long")
	}
	return []byte(strings.ToLower(string(msg[start:off]))), off, nil
}

// skipName moves past a name that may end in a compression pointer.
func skipName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, errors.New("a name runs past the end of the reply")
		}
		l := int(msg[off])
		switch {
		case l == 0:
			return off + 1, nil
		case l&0xC0 == 0xC0:
			if off+2 > len(msg) {
				return 0, errors.New("a name runs past the end of the reply")
			}
			return off + 2, nil
		case l > 63:
			return 0, errors.New("a name in the reply is damaged")
		}
		off += 1 + l
	}
}

func (r *RFC2136) algorithm() string {
	if r.Algorithm == "" {
		return "hmac-sha256"
	}
	return r.Algorithm
}

func (r *RFC2136) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// tsigVariables are the fields of the TSIG record that the signature covers.
func tsigVariables(keyWire, algWire []byte, signed uint64, fudge, tsigErr uint16, other []byte) []byte {
	out := append([]byte(nil), keyWire...)
	out = binary.BigEndian.AppendUint16(out, dnsClassANY)
	out = binary.BigEndian.AppendUint32(out, 0)
	out = append(out, algWire...)
	out = append(out, byte(signed>>40), byte(signed>>32), byte(signed>>24), byte(signed>>16), byte(signed>>8), byte(signed))
	out = binary.BigEndian.AppendUint16(out, fudge)
	out = binary.BigEndian.AppendUint16(out, tsigErr)
	out = binary.BigEndian.AppendUint16(out, uint16(len(other)))
	return append(out, other...)
}

func (r *RFC2136) mac(parts ...[]byte) []byte {
	m := hmac.New(tsigHashes[r.algorithm()], r.Secret)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

// build returns the signed update message and the signature it carries.
func (r *RFC2136) build(fqdn, value string, remove bool) (msg, mac []byte, id uint16, err error) {
	if _, ok := tsigHashes[r.algorithm()]; !ok {
		return nil, nil, 0, fmt.Errorf("TSIG algorithm %q is not supported", r.Algorithm)
	}
	zone := strings.ToLower(strings.TrimSuffix(r.Zone, "."))
	name := strings.ToLower(strings.TrimSuffix(fqdn, "."))
	if name != zone && !strings.HasSuffix(name, "."+zone) {
		return nil, nil, 0, fmt.Errorf("%s is not in the zone %s that the runner's configuration names", name, zone)
	}
	if len(value) == 0 || len(value) > 255 {
		return nil, nil, 0, errors.New("the TXT value must be 1 to 255 characters")
	}
	zoneWire, err := packName(zone)
	if err != nil {
		return nil, nil, 0, err
	}
	nameWire, err := packName(name)
	if err != nil {
		return nil, nil, 0, err
	}
	keyWire, err := packName(r.KeyName)
	if err != nil {
		return nil, nil, 0, err
	}
	algWire, _ := packName(r.algorithm())
	var idBytes [2]byte
	if _, err := io.ReadFull(rand.Reader, idBytes[:]); err != nil {
		return nil, nil, 0, err
	}
	id = binary.BigEndian.Uint16(idBytes[:])

	// Header: an UPDATE with one zone, no prerequisites and one change.
	msg = binary.BigEndian.AppendUint16(nil, id)
	msg = binary.BigEndian.AppendUint16(msg, 5<<11)
	msg = binary.BigEndian.AppendUint16(msg, 1)
	msg = binary.BigEndian.AppendUint16(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, 1)
	msg = binary.BigEndian.AppendUint16(msg, 0)
	msg = append(msg, zoneWire...)
	msg = binary.BigEndian.AppendUint16(msg, dnsTypeSOA)
	msg = binary.BigEndian.AppendUint16(msg, dnsClassIN)
	// Adding uses class IN and a TTL. Removing one value uses class NONE and TTL 0.
	class, ttl := uint16(dnsClassIN), uint32(60)
	if remove {
		class, ttl = dnsClassNON, 0
	}
	msg = append(msg, nameWire...)
	msg = binary.BigEndian.AppendUint16(msg, dnsTypeTXT)
	msg = binary.BigEndian.AppendUint16(msg, class)
	msg = binary.BigEndian.AppendUint32(msg, ttl)
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(value)+1))
	msg = append(msg, byte(len(value)))
	msg = append(msg, value...)

	signed := uint64(r.now().Unix())
	mac = r.mac(msg, tsigVariables(keyWire, algWire, signed, tsigFudge, 0, nil))
	rdata := append([]byte(nil), algWire...)
	rdata = append(rdata, byte(signed>>40), byte(signed>>32), byte(signed>>24), byte(signed>>16), byte(signed>>8), byte(signed))
	rdata = binary.BigEndian.AppendUint16(rdata, tsigFudge)
	rdata = binary.BigEndian.AppendUint16(rdata, uint16(len(mac)))
	rdata = append(rdata, mac...)
	rdata = binary.BigEndian.AppendUint16(rdata, id)
	rdata = binary.BigEndian.AppendUint16(rdata, 0)
	rdata = binary.BigEndian.AppendUint16(rdata, 0)
	msg = append(msg, keyWire...)
	msg = binary.BigEndian.AppendUint16(msg, dnsTypeTSIG)
	msg = binary.BigEndian.AppendUint16(msg, dnsClassANY)
	msg = binary.BigEndian.AppendUint32(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(rdata)))
	msg = append(msg, rdata...)
	binary.BigEndian.PutUint16(msg[10:], 1) // one additional record: the signature
	return msg, mac, id, nil
}

// checkReply reads the server's answer. A refusal is reported with the server's reason.
// An acceptance counts only when it is signed with the key.
func (r *RFC2136) checkReply(reply, requestMAC []byte, id uint16) error {
	if len(reply) < 12 {
		return errors.New("the DNS server's reply is too short")
	}
	flags := binary.BigEndian.Uint16(reply[2:])
	if binary.BigEndian.Uint16(reply) != id || flags&0x8000 == 0 || (flags>>11)&0xF != 5 {
		return errors.New("the DNS server's reply does not belong to the update")
	}
	rcode := int(flags & 0xF)
	off := 12
	var err error
	for i := 0; i < int(binary.BigEndian.Uint16(reply[4:])); i++ {
		if off, err = skipName(reply, off); err != nil {
			return err
		}
		off += 4
	}
	records := int(binary.BigEndian.Uint16(reply[6:])) + int(binary.BigEndian.Uint16(reply[8:])) + int(binary.BigEndian.Uint16(reply[10:]))
	additional := int(binary.BigEndian.Uint16(reply[10:]))
	last, lastType, lastData := -1, 0, []byte(nil)
	for i := 0; i < records; i++ {
		start := off
		if off, err = skipName(reply, off); err != nil {
			return err
		}
		if off+10 > len(reply) {
			return errors.New("the DNS server's reply is cut short")
		}
		typ := int(binary.BigEndian.Uint16(reply[off:]))
		n := int(binary.BigEndian.Uint16(reply[off+8:]))
		off += 10
		if off+n > len(reply) {
			return errors.New("the DNS server's reply is cut short")
		}
		last, lastType, lastData = start, typ, reply[off:off+n]
		off += n
	}
	signed := additional > 0 && lastType == dnsTypeTSIG && off == len(reply)
	tsigErr := 0
	var keyWire, algWire, mac, other []byte
	var when uint64
	var fudge, origID uint16
	if signed {
		var p int
		if keyWire, _, err = readName(reply, last); err != nil {
			return err
		}
		if algWire, p, err = readName(lastData, 0); err != nil {
			return err
		}
		if p+10 > len(lastData) {
			return errors.New("the signature on the DNS server's reply is cut short")
		}
		for _, b := range lastData[p : p+6] {
			when = when<<8 | uint64(b)
		}
		fudge = binary.BigEndian.Uint16(lastData[p+6:])
		n := int(binary.BigEndian.Uint16(lastData[p+8:]))
		p += 10
		if p+n+6 > len(lastData) {
			return errors.New("the signature on the DNS server's reply is cut short")
		}
		mac = lastData[p : p+n]
		p += n
		origID = binary.BigEndian.Uint16(lastData[p:])
		tsigErr = int(binary.BigEndian.Uint16(lastData[p+2:]))
		n = int(binary.BigEndian.Uint16(lastData[p+4:]))
		if p+6+n != len(lastData) {
			return errors.New("the signature on the DNS server's reply is damaged")
		}
		other = lastData[p+6:]
	}
	if rcode != 0 {
		text := dnsRcodeText[rcode]
		if text == "" {
			text = fmt.Sprintf("code %d", rcode)
		}
		if t := tsigErrorText[tsigErr]; t != "" {
			text += "; TSIG error " + t
		}
		return fmt.Errorf("the DNS server refused the update: %s", text)
	}
	if !signed {
		return errors.New("the DNS server's reply is not signed, so it is not trusted")
	}
	wantKey, _ := packName(r.KeyName)
	wantAlg, _ := packName(r.algorithm())
	if tsigErr != 0 || string(keyWire) != string(wantKey) || string(algWire) != string(wantAlg) {
		return errors.New("the DNS server's reply is signed with a different key or algorithm")
	}
	// The signature covers the request's signature, the reply as it was before the
	// signature was added, and the signature's own fields.
	bare := append([]byte(nil), reply[:last]...)
	binary.BigEndian.PutUint16(bare, origID)
	binary.BigEndian.PutUint16(bare[10:], uint16(additional-1))
	prior := binary.BigEndian.AppendUint16(nil, uint16(len(requestMAC)))
	prior = append(prior, requestMAC...)
	want := r.mac(prior, bare, tsigVariables(keyWire, algWire, when, fudge, 0, other))
	if !hmac.Equal(mac, want) {
		return errors.New("the signature on the DNS server's reply is wrong")
	}
	if d := r.now().Unix() - int64(when); d > int64(fudge) || d < -int64(fudge) {
		return errors.New("the DNS server's reply was signed at a time too far from this host's clock")
	}
	return nil
}

func (r *RFC2136) update(ctx context.Context, fqdn, value string, remove bool) error {
	msg, mac, id, err := r.build(fqdn, value, remove)
	if err != nil {
		return err
	}
	timeout := r.Timeout
	if timeout == 0 {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", r.Server)
	if err != nil {
		return fmt.Errorf("the DNS server could not be reached: %v", err)
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	out := binary.BigEndian.AppendUint16(nil, uint16(len(msg)))
	if _, err := conn.Write(append(out, msg...)); err != nil {
		return fmt.Errorf("the update could not be sent to the DNS server: %v", err)
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return fmt.Errorf("the DNS server did not answer the update: %v", err)
	}
	reply := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, reply); err != nil {
		return fmt.Errorf("the DNS server's reply was cut short: %v", err)
	}
	return r.checkReply(reply, mac, id)
}

// Present implements DNSSolver. Adding a value that is already there changes nothing.
func (r *RFC2136) Present(ctx context.Context, fqdn, value string) error {
	return r.update(ctx, fqdn, value, false)
}

// CleanUp implements DNSSolver. It removes this one value; removing a value that is not
// there changes nothing.
func (r *RFC2136) CleanUp(ctx context.Context, fqdn, value string) error {
	return r.update(ctx, fqdn, value, true)
}
