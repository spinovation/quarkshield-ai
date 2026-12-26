package clmtest

// A pretend name server that takes dynamic updates (RFC 2136) signed with TSIG
// (RFC 8945) over TCP. It checks the signature, the key name, the algorithm, the clock
// and the zone, changes the same TXT records the pretend resolver reads, and signs its
// answer.

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"hash"
	"io"
	"net"
	"strings"
	"time"
)

// UpdateServer holds the knobs and the record of the pretend name server.
type UpdateServer struct {
	Zone      string
	KeyName   string
	Algorithm string // hmac-sha256 or hmac-sha512
	Secret    []byte
	Refuse    bool // the server's policy refuses the change
	Unsigned  bool // the answer carries no signature
	BadMAC    bool // the answer's signature is wrong
	Updates   int  // updates that were accepted
	listener  net.Listener
}

// StartUpdateServer starts the pretend name server and returns its host:port.
func (ca *FakeCA) StartUpdateServer() string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	ca.mu.Lock()
	ca.Update.listener = l
	if ca.Update.Zone == "" {
		ca.Update.Zone = "example.com"
	}
	if ca.Update.KeyName == "" {
		ca.Update.KeyName = "clm-runner.keys.example.com"
	}
	if ca.Update.Algorithm == "" {
		ca.Update.Algorithm = "hmac-sha256"
	}
	if ca.Update.Secret == nil {
		ca.Update.Secret = []byte("test-only-tsig-secret-0123456789abcdef")
	}
	ca.mu.Unlock()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				var size [2]byte
				if _, err := io.ReadFull(conn, size[:]); err != nil {
					return
				}
				msg := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(conn, msg); err != nil {
					return
				}
				reply := ca.handleUpdate(msg)
				_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...))
			}()
		}
	}()
	return l.Addr().String()
}

// SeedUpdateTXT puts a value at a name as if another client had added it.
func (ca *FakeCA) SeedUpdateTXT(name, value string) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	name = strings.ToLower(name)
	if ca.txt[name] == nil {
		ca.txt[name] = map[string]string{}
	}
	ca.txt[name]["upd:"+value] = value
}

// wireName reads a name, following compression pointers as real clients send them, and
// returns it as text and where it ends in the message.
func wireName(msg []byte, off int) (string, int, bool) {
	var labels []string
	end, jumps := -1, 0
	for {
		if off >= len(msg) {
			return "", 0, false
		}
		l := int(msg[off])
		if l&0xC0 == 0xC0 {
			if off+2 > len(msg) || jumps > 10 {
				return "", 0, false
			}
			if end < 0 {
				end = off + 2
			}
			off = (l&0x3F)<<8 | int(msg[off+1])
			jumps++
			continue
		}
		off++
		if l == 0 {
			if end < 0 {
				end = off
			}
			return strings.ToLower(strings.Join(labels, ".")), end, true
		}
		if l > 63 || off+l > len(msg) {
			return "", 0, false
		}
		labels = append(labels, string(msg[off:off+l]))
		off += l
	}
}

func nameWire(name string) []byte {
	var out []byte
	for _, l := range strings.Split(strings.ToLower(name), ".") {
		out = append(out, byte(len(l)))
		out = append(out, l...)
	}
	return append(out, 0)
}

func u48(v uint64) []byte {
	return []byte{byte(v >> 40), byte(v >> 32), byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}

func (ca *FakeCA) handleUpdate(msg []byte) []byte {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	u := &ca.Update
	hashes := map[string]func() hash.Hash{"hmac-sha256": sha256.New, "hmac-sha512": sha512.New}
	sum := func(parts ...[]byte) []byte {
		m := hmac.New(hashes[u.Algorithm], u.Secret)
		for _, p := range parts {
			m.Write(p)
		}
		return m.Sum(nil)
	}
	vars := func(key, alg string, when uint64, tsigErr uint16) []byte {
		out := append(nameWire(key), 0, 255, 0, 0, 0, 0)
		out = append(out, nameWire(alg)...)
		out = append(out, u48(when)...)
		out = binary.BigEndian.AppendUint16(out, 300)
		out = binary.BigEndian.AppendUint16(out, tsigErr)
		return binary.BigEndian.AppendUint16(out, 0)
	}
	var id uint16
	if len(msg) >= 2 {
		id = binary.BigEndian.Uint16(msg)
	}
	// answer builds the reply. requestMAC nil means the reply is not signed.
	answer := func(rcode int, tsigErr uint16, requestMAC []byte, key, alg string) []byte {
		out := binary.BigEndian.AppendUint16(nil, id)
		out = binary.BigEndian.AppendUint16(out, 0x8000|5<<11|uint16(rcode))
		out = append(out, 0, 0, 0, 0, 0, 0, 0, 0)
		if key == "" || u.Unsigned {
			return out
		}
		now := uint64(time.Now().Unix())
		var mac []byte
		if requestMAC != nil {
			prior := append(binary.BigEndian.AppendUint16(nil, uint16(len(requestMAC))), requestMAC...)
			mac = sum(prior, out, vars(key, alg, now, 0))
			if u.BadMAC {
				mac[0] ^= 0xFF
			}
		}
		rdata := append(nameWire(alg), u48(now)...)
		rdata = binary.BigEndian.AppendUint16(rdata, 300)
		rdata = binary.BigEndian.AppendUint16(rdata, uint16(len(mac)))
		rdata = append(rdata, mac...)
		rdata = binary.BigEndian.AppendUint16(rdata, id)
		rdata = binary.BigEndian.AppendUint16(rdata, tsigErr)
		rdata = binary.BigEndian.AppendUint16(rdata, 0)
		out = append(out, nameWire(key)...)
		out = append(out, 0, 250, 0, 255, 0, 0, 0, 0)
		out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
		out = append(out, rdata...)
		binary.BigEndian.PutUint16(out[10:], 1)
		return out
	}
	formerr := answer(1, 0, nil, "", "")
	if len(msg) < 12 || (binary.BigEndian.Uint16(msg[2:])>>11)&0xF != 5 ||
		binary.BigEndian.Uint16(msg[4:]) != 1 || binary.BigEndian.Uint16(msg[6:]) != 0 ||
		binary.BigEndian.Uint16(msg[8:]) != 1 || binary.BigEndian.Uint16(msg[10:]) != 1 {
		return formerr
	}
	zone, off, ok := wireName(msg, 12)
	if !ok || off+4 > len(msg) || binary.BigEndian.Uint16(msg[off:]) != 6 {
		return formerr
	}
	off += 4
	name, off, ok := wireName(msg, off)
	if !ok || off+10 > len(msg) {
		return formerr
	}
	typ, class := binary.BigEndian.Uint16(msg[off:]), binary.BigEndian.Uint16(msg[off+2:])
	n := int(binary.BigEndian.Uint16(msg[off+8:]))
	off += 10
	if typ != 16 || off+n > len(msg) || n < 2 || int(msg[off]) != n-1 {
		return formerr
	}
	value := string(msg[off+1 : off+n])
	off += n
	// The signature record.
	tsigStart := off
	key, off, ok := wireName(msg, off)
	if !ok || off+10 > len(msg) || binary.BigEndian.Uint16(msg[off:]) != 250 {
		return formerr
	}
	off += 10
	alg, off, ok := wireName(msg, off)
	if !ok || off+10 > len(msg) {
		return formerr
	}
	var when uint64
	for _, b := range msg[off : off+6] {
		when = when<<8 | uint64(b)
	}
	macLen := int(binary.BigEndian.Uint16(msg[off+8:]))
	off += 10
	if off+macLen+6 != len(msg) {
		return formerr
	}
	mac := msg[off : off+macLen]
	if key != u.KeyName || alg != u.Algorithm {
		return answer(9, 17, nil, key, alg) // BADKEY
	}
	bare := append([]byte(nil), msg[:tsigStart]...)
	binary.BigEndian.PutUint16(bare[10:], 0)
	if !hmac.Equal(mac, sum(bare, vars(key, alg, when, 0))) {
		return answer(9, 16, nil, key, alg) // BADSIG
	}
	if d := time.Now().Unix() - int64(when); d > 300 || d < -300 {
		return answer(9, 18, mac, key, alg) // BADTIME
	}
	if zone != u.Zone || (name != zone && !strings.HasSuffix(name, "."+zone)) {
		return answer(10, 0, mac, key, alg)
	}
	if u.Refuse {
		return answer(5, 0, mac, key, alg)
	}
	switch class {
	case 1:
		if ca.txt[name] == nil {
			ca.txt[name] = map[string]string{}
		}
		if _, there := ca.txt[name]["upd:"+value]; !there {
			ca.txt[name]["upd:"+value] = value
			ca.TXTCreated++
		}
	case 254:
		if _, there := ca.txt[name]["upd:"+value]; there {
			delete(ca.txt[name], "upd:"+value)
			if len(ca.txt[name]) == 0 {
				delete(ca.txt, name)
			}
			ca.TXTDeleted++
		}
	default:
		return formerr
	}
	u.Updates++
	return answer(0, 0, mac, key, alg)
}
