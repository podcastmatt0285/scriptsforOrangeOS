package door

// Fuzz tests for everything in this package that reads bytes another device
// chose: the knock at the gate, the host's hello, pairing frames, records,
// the records inside a tunnel, transfer offers and the transfer stream.
//
// `go test` runs each one over its seed corpus. To search for new inputs:
//
//	go test -run '^$' -fuzz '^FuzzOpenKnock$' -fuzztime 60s ./internal/door

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var fuzzKey = func() (k [32]byte) {
	copy(k[:], "ssh-vault fuzz knock key 32 byte")
	return
}()

// The knock at the gate. Any bytes: no panic, and whatever opens carries
// the fingerprint a real knock made with the key carries (the fuzzer runs
// in several processes, so a knock from another one can be real too). A
// real knock changed at one place never opens, apart from the one bit the
// format sets at random (the top bit of the X25519 key, which is cleared).
func FuzzOpenKnock(f *testing.F) {
	var fp [32]byte
	copy(fp[:], "client certificate fingerprint!!")
	knock, _, err := buildKnock(fuzzKey, fp)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(knock, uint16(0), byte(0))
	f.Add(knock, uint16(16+31), byte(0x80))
	f.Add(knock, uint16(100), byte(1))
	f.Add(make([]byte, KnockSize), uint16(0), byte(0))
	f.Add([]byte{1, 2, 3}, uint16(0), byte(0))
	f.Fuzz(func(t *testing.T, b []byte, at uint16, flip byte) {
		if _, got, ok := openKnock(b, fuzzKey); ok && (len(b) != KnockSize || got != fp) {
			t.Fatalf("a %d-byte knock opened with fingerprint %x", len(b), got)
		}
		k, _, err := buildKnock(fuzzKey, fp)
		if err != nil {
			t.Fatal(err)
		}
		i := int(at) % len(k)
		k[i] ^= flip
		_, got, ok := openKnock(k, fuzzKey)
		harmless := flip == 0 || (i == knockNonceLen+31 && flip&0x7f == 0)
		if ok != harmless {
			t.Fatalf("knock with byte %d xor %#x: opened %v", i, flip, ok)
		}
		if ok && got != fp {
			t.Fatal("the knock opened with another fingerprint")
		}
	})
}

// The host's hello inside the second handshake message.
func FuzzParseHello(f *testing.F) {
	h := &hello{Mode: ModeTransfer, KEMKey: bytes.Repeat([]byte{7}, 1184), ClientName: "phone", HostName: "pixel"}
	f.Add(h.marshal())
	h.Mode, h.ClientName, h.HostName, h.KEMKey = ModeControl, "", "", nil
	f.Add(h.marshal())
	f.Add([]byte{protoVersion})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		got, err := parseHello(b)
		if err != nil {
			return
		}
		// Whatever parses must say the same thing when written again.
		again, err := parseHello(got.marshal())
		if err != nil {
			t.Fatalf("a parsed hello didn't parse again: %v", err)
		}
		if again.Mode != got.Mode || again.ClientName != got.ClientName || again.HostName != got.HostName ||
			!bytes.Equal(again.KEMKey, got.KEMKey) || again.SessionID != got.SessionID || again.HostFP != got.HostFP {
			t.Fatal("a hello changed when written again")
		}
	})
}

// Length-prefixed pairing frames, and the seed frames sealed inside them.
func FuzzPairingFrames(f *testing.F) {
	var buf bytes.Buffer
	_ = writeFrame(&buf, sealFrame(fuzzKey, 0, make([]byte, SeedLen)))
	f.Add(buf.Bytes())
	f.Add([]byte{0xff, 0xff, 1})
	f.Add([]byte{0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		fr, err := readFrame(bytes.NewReader(b))
		if err != nil {
			return
		}
		if len(fr) > maxFrame {
			t.Fatalf("read a %d-byte frame", len(fr))
		}
		if p, err := openFrame(fuzzKey, 0, fr); err == nil && !bytes.Equal(fr, buf.Bytes()[2:]) {
			t.Fatalf("a frame we didn't seal opened (%d bytes)", len(p))
		}
	})
}

func fuzzChain() *chain {
	c := &chain{}
	copy(c.code[:], "ssh-vault fuzz chain code 32 byt")
	return c
}

var fuzzHoles = bytes.Repeat([]byte{0x5a}, 3*SeedLen)

// Records on the wire. Random bytes never open, and a real record opens
// only as it was sealed.
func FuzzReadRecord(f *testing.F) {
	rec, err := sealRecord(fuzzChain(), fuzzHoles, []byte("hello through three holes"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(rec, uint16(0), byte(0))
	f.Add(rec, uint16(5), byte(1))
	f.Add(rec, uint16(0), byte(0xff))
	f.Add([]byte{0, 16}, uint16(0), byte(0))
	f.Fuzz(func(t *testing.T, b []byte, at uint16, flip byte) {
		if p, err := readRecord(bytes.NewReader(b), fuzzChain(), fuzzHoles); err == nil {
			if !bytes.HasPrefix(b, rec) {
				t.Fatalf("a record we didn't seal opened: %q", p)
			}
		}
		r := append([]byte(nil), rec...)
		i := int(at) % len(r)
		r[i] ^= flip
		p, err := readRecord(bytes.NewReader(r), fuzzChain(), fuzzHoles)
		if flip == 0 {
			if err != nil || string(p) != "hello through three holes" {
				t.Fatalf("the real record didn't open: %v", err)
			}
		} else if err == nil {
			t.Fatalf("a record changed at byte %d opened", i)
		}
	})
}

// fuzzRecords turns fuzz bytes into records: direction (1), kind (1),
// channel id (4), body length (2), body.
func fuzzRecords(b []byte) (out []struct {
	toHost bool
	kind   byte
	id     uint32
	body   []byte
}) {
	for len(b) >= 8 && len(out) < 64 {
		n := int(binary.BigEndian.Uint16(b[6:8])) % (MaxRecord - 8)
		rec := struct {
			toHost bool
			kind   byte
			id     uint32
			body   []byte
		}{b[0]&1 == 0, b[1], binary.BigEndian.Uint32(b[2:6]), nil}
		b = b[8:]
		if n > len(b) {
			n = len(b)
		}
		rec.body, b = b[:n], b[n:]
		out = append(out, rec)
	}
	return out
}

func encRec(toHost bool, kind byte, id uint32, body []byte) []byte {
	d := byte(1)
	if toHost {
		d = 0
	}
	b := []byte{d, kind}
	b = binary.BigEndian.AppendUint32(b, id)
	b = binary.BigEndian.AppendUint16(b, uint16(len(body)))
	return append(b, body...)
}

// What either side of a tunnel does with records the other side chose,
// once past the three-hole proof: from a paired device that misbehaves.
// Nothing may panic or hang, and the tunnel either keeps going or ends.
func FuzzTunnelRecords(f *testing.F) {
	f.Add(encRec(true, kOpen, 1, append([]byte{4}, "echo"...)))
	f.Add(append(encRec(true, kOpen, 3, append([]byte{4}, "echo"...)), encRec(true, kData, 3, []byte("hi"))...))
	f.Add(encRec(false, kRekeyStart, 0, make([]byte, 32+1184)))
	f.Add(encRec(true, kRekeyReply, 0, make([]byte, 32+1088)))
	f.Add(encRec(false, kRekeySwitch, 0, nil))
	f.Add(encRec(true, kWindow, 1, []byte{0xff, 0xff, 0xff, 0xff}))
	f.Add(encRec(true, kClose, 0, []byte("bye")))
	f.Add(encRec(false, 0xee, 9, nil))
	f.Add(append(encRec(true, kOpen, 1, []byte{200}), encRec(true, kCloseCh, 1, nil)...))
	f.Fuzz(func(t *testing.T, b []byte) {
		recs := fuzzRecords(b)
		if len(recs) == 0 {
			return
		}
		opener := func(kind string, meta []byte) (func(*Channel), string) {
			if kind != "echo" {
				return nil, "no"
			}
			return func(c *Channel) {
				_, _ = io.Copy(c, c)
				_ = c.Close()
			}, ""
		}
		host, cli, done, _ := tunnelPair(t, RekeyPolicy{}, opener)
		defer done()
		for _, r := range recs {
			from := host
			if r.toHost {
				from = cli
			}
			if from.write(r.kind, r.id, r.body) != nil {
				break
			}
		}
		// Both sides must still answer: keep-alives go through or the
		// tunnel has ended.
		deadline := time.After(10 * time.Second)
		for _, tn := range []*Tunnel{host, cli} {
			_ = tn.write(kKeepAlive, 0, nil)
			select {
			case <-tn.Done():
			case <-time.After(20 * time.Millisecond):
			case <-deadline:
				t.Fatal("a tunnel hung")
			}
		}
	})
}

// Transfer offers.
func FuzzParseOffer(f *testing.F) {
	for _, o := range []Offer{{Name: "notes.txt", Size: 3, Files: 1}, {Name: "photos", Dir: true, Size: 9, Files: 3}} {
		b, _ := json.Marshal(o)
		f.Add(b)
	}
	f.Add([]byte(`{"name":"../x","size":1,"files":1}`))
	f.Add([]byte(`{"name":"a","size":-1,"files":1}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		o, err := ParseOffer(b)
		if err != nil {
			return
		}
		if validItemName(o.Name) != nil || o.Size < 0 || o.Files < 0 || o.Files > maxFiles {
			t.Fatalf("a bad offer passed: %+v", o)
		}
		if strings.ContainsAny(o.Name, "/\\\x00") || o.Name == "." || o.Name == ".." {
			t.Fatalf("an offer named %q passed", o.Name)
		}
	})
}

// The transfer stream from a sender that misbehaves: nothing may be written
// outside the destination, and a refused transfer leaves nothing in it.
func FuzzReceiveStream(f *testing.F) {
	f.Add([]byte(`{"name":"f","size":1,"files":1}`), fileRec("f", []byte("x")))
	f.Add([]byte(`{"name":"d","dir":true,"size":2,"files":2}`), append(fileRec("d/a", []byte("a")), fileRec("d/b/c", []byte("b"))...))
	f.Add([]byte(`{"name":"d","dir":true,"size":1,"files":1}`), fileRec("d/../../x", []byte("x")))
	f.Add([]byte(`{"name":"d","dir":true,"size":0,"files":0}`), append([]byte{'E'}, make([]byte, 64)...))
	f.Add([]byte(`{"name":"f","size":1,"files":1}`), append(fileRec("f", []byte("x")), 'E'))
	f.Fuzz(func(t *testing.T, meta, stream []byte) {
		o, err := ParseOffer(meta)
		if err != nil || o.Size > 1<<20 {
			return
		}
		root := t.TempDir()
		dest := filepath.Join(root, "dest")
		results := make(chan error, 1)
		opener := func(kind string, m []byte) (func(*Channel), string) {
			return func(c *Channel) {
				_, err := ReceiveItem(c, o, dest, nil)
				results <- err
				_ = c.Close()
			}, ""
		}
		_, cli, done, _ := tunnelPair(t, RekeyPolicy{}, opener)
		defer done()
		ch, err := cli.OpenChannel(XferKind, meta, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			_, _ = ch.Write(stream)
			_ = ch.CloseWrite()
			_, _ = io.Copy(io.Discard, ch)
		}()
		var rerr error
		select {
		case rerr = <-results:
		case <-time.After(20 * time.Second):
			t.Fatal("the receiver hung")
		}
		_ = ch.Close()
		top, _ := os.ReadDir(root)
		if len(top) > 1 || (len(top) == 1 && top[0].Name() != "dest") {
			t.Fatalf("something was written next to the destination: %v", top)
		}
		in, _ := os.ReadDir(dest)
		if rerr != nil && len(in) != 0 {
			t.Fatalf("a refused transfer (%v) left %v", rerr, in)
		}
		if rerr == nil && (len(in) != 1 || in[0].Name() != o.Name) {
			t.Fatalf("an accepted transfer left %v", in)
		}
		_ = filepath.Walk(dest, func(p string, fi os.FileInfo, err error) error {
			if err == nil && fi.Mode()&os.ModeSymlink != 0 {
				t.Fatalf("a link was made: %s", p)
			}
			return nil
		})
	})
}

// scripted plays the other client's side of the peer exchange from fixed
// bytes and throws away what this side writes.
type scripted struct{ r *bytes.Reader }

func (s scripted) Read(p []byte) (int, error)  { return s.r.Read(p) }
func (s scripted) Write(p []byte) (int, error) { return len(p), nil }

// FuzzPeerExchange sends each side of the client-to-client exchange
// whatever the other client (or a host relaying it) might send. Random
// keys must not pass the commit check, and nothing may panic.
func FuzzPeerExchange(f *testing.F) {
	frames := func(fs ...[]byte) []byte {
		var b bytes.Buffer
		for _, x := range fs {
			_ = writeFrame(&b, x)
		}
		return b.Bytes()
	}
	f.Add(frames(make([]byte, msgBLen)), true)
	f.Add(frames(append([]byte{peerVersion}, make([]byte, msgBLen-1)...)), true)
	f.Add(frames(make([]byte, commitLen), make([]byte, revealLen)), false)
	f.Add(frames(make([]byte, commitLen), append([]byte{peerVersion}, make([]byte, revealLen-1)...)), false)
	f.Add([]byte{0xff, 0xff}, false)
	var sid [sessionIDBytes]byte
	f.Fuzz(func(t *testing.T, in []byte, starts bool) {
		k, err := peerExchange(scripted{bytes.NewReader(in)}, starts, "laptop", "phone", sid)
		if err != nil {
			return
		}
		defer k.wipe()
		if !starts {
			// B only finishes if A's reveal hashes to A's commit.
			r := bytes.NewReader(in)
			commit, _ := readFrame(r)
			reveal, _ := readFrame(r)
			if !bytes.Equal(peerCommit(reveal[:msgALen]), commit) {
				t.Fatal("finished with a reveal that doesn't match the commit")
			}
		}
	})
}
