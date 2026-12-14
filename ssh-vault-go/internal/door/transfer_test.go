package door

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func receiverOpener(dest string, results chan<- string) Opener {
	return func(kind string, meta []byte) (func(*Channel), string) {
		if kind != XferKind {
			return nil, "no"
		}
		o, err := ParseOffer(meta)
		if err != nil {
			return nil, err.Error()
		}
		return func(ch *Channel) {
			p, err := ReceiveItem(ch, o, dest, nil)
			if err != nil {
				results <- "ERR " + err.Error()
				return
			}
			results <- p
		}, ""
	}
}

func TestSendFolderAndFile(t *testing.T) {
	src := t.TempDir()
	dest := t.TempDir()
	dir := filepath.Join(src, "photos")
	_ = os.MkdirAll(filepath.Join(dir, "trip", "day1"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello"), 0o644)
	big := bytes.Repeat([]byte("orange"), 400000)
	_ = os.WriteFile(filepath.Join(dir, "trip", "day1", "big.bin"), big, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "empty"), nil, 0o644)
	_ = os.Symlink("/etc/passwd", filepath.Join(dir, "link"))

	results := make(chan string, 4)
	host, cli, done, _ := tunnelPair(t, DefaultTransferPolicy(), receiverOpener(dest, results))
	defer done()
	_ = host

	o, _, skipped, err := Scan(dir)
	if err != nil || o.Files != 3 || skipped != 1 || o.Size != int64(5+len(big)) {
		t.Fatalf("scan: %+v skipped %d err %v", o, skipped, err)
	}
	if !strings.Contains(o.Describe(), "folder 'photos'") || !strings.Contains(o.Describe(), "3 files") {
		t.Fatal(o.Describe())
	}
	name, err := SendItem(cli, dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := <-results
	if name != "photos" || got != filepath.Join(dest, "photos") {
		t.Fatalf("name %q path %q", name, got)
	}
	b, _ := os.ReadFile(filepath.Join(dest, "photos", "trip", "day1", "big.bin"))
	if !bytes.Equal(b, big) {
		t.Fatal("big file changed")
	}
	if _, err := os.Lstat(filepath.Join(dest, "photos", "link")); err == nil {
		t.Fatal("a link was sent")
	}
	// Same folder again: a new name, nothing overwritten.
	if name, err = SendItem(cli, dir, nil); err != nil || name != "photos (2)" {
		t.Fatalf("second send: %q %v", name, err)
	}
	<-results
	// A single file, twice.
	f := filepath.Join(src, "note.txt")
	_ = os.WriteFile(f, []byte("note"), 0o644)
	if name, err = SendItem(cli, f, nil); err != nil || name != "note.txt" {
		t.Fatalf("file: %q %v", name, err)
	}
	<-results
	if name, err = SendItem(cli, f, nil); err != nil || name != "note (2).txt" {
		t.Fatalf("file again: %q %v", name, err)
	}
	<-results
	left, _ := filepath.Glob(filepath.Join(dest, ".ssh-vault-partial-*"))
	if len(left) != 0 {
		t.Fatal("partial folders left behind")
	}
}

// rawSend writes a hand-made transfer stream, to try what a hostile sender
// could do.
func rawSend(t *testing.T, cli *Tunnel, o Offer, stream []byte) string {
	t.Helper()
	meta, _ := json.Marshal(o)
	ch, err := cli.OpenChannel(XferKind, meta, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = ch.Write(stream)
	_ = ch.CloseWrite()
	b, _ := io.ReadAll(ch)
	_ = ch.Close()
	return string(b)
}

func fileRec(rel string, data []byte) []byte {
	b := []byte{'F'}
	b = binary.BigEndian.AppendUint16(b, uint16(len(rel)))
	b = append(b, rel...)
	b = binary.BigEndian.AppendUint64(b, uint64(len(data)))
	b = binary.BigEndian.AppendUint32(b, 0o644)
	return append(b, data...)
}

func TestReceiverRefusesBadSenders(t *testing.T) {
	dest := t.TempDir()
	results := make(chan string, 8)
	_, cli, done, _ := tunnelPair(t, DefaultTransferPolicy(), receiverOpener(dest, results))
	defer done()
	cases := []struct {
		name   string
		o      Offer
		stream []byte
		want   string
	}{
		{"escape", Offer{Name: "d", Dir: true, Size: 1, Files: 1}, fileRec("d/../../x", []byte("x")), "refused a file path"},
		{"other root", Offer{Name: "d", Dir: true, Size: 1, Files: 1}, fileRec("e/x", []byte("x")), "refused a file path"},
		{"too big", Offer{Name: "f", Size: 1, Files: 1}, fileRec("f", []byte("xx")), "more data"},
		{"too many", Offer{Name: "d", Dir: true, Size: 2, Files: 1}, append(fileRec("d/a", []byte("a")), fileRec("d/b", []byte("b"))...), "more files"},
		{"bad hash", Offer{Name: "f", Size: 1, Files: 1}, append(fileRec("f", []byte("x")), append([]byte{'E'}, make([]byte, 64)...)...), "SHA-512"},
		{"short", Offer{Name: "f", Size: 5, Files: 1}, fileRec("f", []byte("x")), "stopped"},
	}
	for _, c := range cases {
		got := rawSend(t, cli, c.o, c.stream)
		r := <-results
		if !strings.Contains(got, c.want) || !strings.Contains(r, c.want) {
			t.Errorf("%s: sender saw %q, receiver %q", c.name, got, r)
		}
	}
	entries, _ := os.ReadDir(dest)
	if len(entries) != 0 {
		t.Fatalf("something was left in the destination: %v", entries)
	}
}

func TestSSHThroughTunnel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); c.Close() }()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	opener := func(kind string, _ []byte) (func(*Channel), string) {
		if kind == SSHKind {
			return ServeSSH(port), ""
		}
		return nil, "no"
	}
	_, cli, done, _ := tunnelPair(t, DefaultTransferPolicy(), opener)
	defer done()
	f, err := ForwardSSH(cli)
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(f.Port())))
	if err != nil {
		t.Fatal(err)
	}
	msg := bytes.Repeat([]byte("SSH-2.0-test "), 20000)
	go func() { _, _ = c.Write(msg); c.(*net.TCPConn).CloseWrite() }()
	got, _ := io.ReadAll(c)
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo through the door: %d of %d bytes", len(got), len(msg))
	}
}
