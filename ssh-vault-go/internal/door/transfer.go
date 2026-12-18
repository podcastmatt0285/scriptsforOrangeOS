package door

import (
	"bufio"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Offer describes an item before it's sent. Both ends see it in their
// permission prompt.
type Offer struct {
	Name  string `json:"name"`
	Dir   bool   `json:"dir"`
	Size  int64  `json:"size"`
	Files int    `json:"files"`
}

// Describe reads like the prompt: folder 'photos' (412 MB, 86 files).
func (o Offer) Describe() string {
	if o.Dir {
		f := "files"
		if o.Files == 1 {
			f = "file"
		}
		return fmt.Sprintf("folder '%s' (%s, %d %s)", o.Name, HumanSize(o.Size), o.Files, f)
	}
	return fmt.Sprintf("file '%s' (%s)", o.Name, HumanSize(o.Size))
}

// HumanSize prints bytes as B, KB, MB or GB.
func HumanSize(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

// XferKind is the channel kind for a Door 2 transfer.
const XferKind = "xfer"

// maxFiles caps one item, so a bad offer can't promise millions of files.
const maxFiles = 200000

type itemFile struct {
	rel  string // slash-separated, inside the item
	abs  string
	size int64
	mode fs.FileMode
}

// Scan reads a file or folder and makes its offer. Links and special files
// in a folder are left out and counted in skipped.
func Scan(path string) (Offer, []itemFile, int, error) {
	path = filepath.Clean(path)
	fi, err := os.Stat(path)
	if err != nil {
		return Offer{}, nil, 0, err
	}
	name := filepath.Base(path)
	if err := validItemName(name); err != nil {
		return Offer{}, nil, 0, err
	}
	if fi.Mode().IsRegular() {
		return Offer{Name: name, Size: fi.Size(), Files: 1},
			[]itemFile{{rel: name, abs: path, size: fi.Size(), mode: fi.Mode().Perm()}}, 0, nil
	}
	if !fi.IsDir() {
		return Offer{}, nil, 0, errors.New("only files and folders can be sent")
	}
	o := Offer{Name: name, Dir: true}
	var files []itemFile
	skipped := 0
	err = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			skipped++
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			skipped++
			return nil
		}
		info, err := d.Info()
		if err != nil {
			skipped++
			return nil
		}
		rel, _ := filepath.Rel(path, p)
		files = append(files, itemFile{rel: name + "/" + filepath.ToSlash(rel), abs: p, size: info.Size(), mode: info.Mode().Perm()})
		o.Size += info.Size()
		if len(files) > maxFiles {
			return errors.New("that folder has too many files to send at once")
		}
		return nil
	})
	if err != nil {
		return Offer{}, nil, 0, err
	}
	o.Files = len(files)
	return o, files, skipped, nil
}

func validItemName(n string) error {
	if n == "" || n == "." || n == ".." || strings.ContainsAny(n, "/\\\x00") || len(n) > 255 {
		return errors.New("that name can't be sent")
	}
	return nil
}

// Progress is called as bytes move: done of total.
type Progress func(done, total int64)

// SendItem offers an item to the other side and sends it once they allow
// it. Ask this side's person first: this function doesn't.
func SendItem(t *Tunnel, path string, progress Progress) (string, error) {
	offer, files, _, err := Scan(path)
	if err != nil {
		return "", err
	}
	meta, _ := json.Marshal(offer)
	ch, err := t.OpenChannel(XferKind, meta, ApproveWait)
	if err != nil {
		return "", err
	}
	defer ch.Close()
	if err := sendFiles(ch, offer, files, progress); err != nil {
		// The receiver may have stopped us with a reason; read it.
		if res := readAnswer(ch); strings.HasPrefix(res, "ERR ") {
			return "", errors.New(strings.TrimPrefix(res, "ERR "))
		}
		return "", err
	}
	s := readAnswer(ch)
	if strings.HasPrefix(s, "OK ") {
		return strings.TrimPrefix(s, "OK "), nil
	}
	if strings.HasPrefix(s, "ERR ") {
		return "", errors.New(strings.TrimPrefix(s, "ERR "))
	}
	return "", errors.New("the other side didn't confirm the transfer")
}

func readAnswer(ch *Channel) string {
	res, _ := io.ReadAll(io.LimitReader(ch, 4096))
	return string(res)
}

func sendFiles(ch *Channel, offer Offer, files []itemFile, progress Progress) error {
	w := bufio.NewWriterSize(ch, MaxRecord)
	sum := sha512.New()
	var done int64
	buf := make([]byte, 64*1024)
	for _, f := range files {
		hdr := make([]byte, 0, 32+len(f.rel))
		hdr = append(hdr, 'F')
		hdr = binary.BigEndian.AppendUint16(hdr, uint16(len(f.rel)))
		hdr = append(hdr, f.rel...)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(f.size))
		hdr = binary.BigEndian.AppendUint32(hdr, uint32(f.mode))
		if _, err := w.Write(hdr); err != nil {
			return err
		}
		hashHeader(sum, f.rel, f.size)
		in, err := os.Open(f.abs)
		if err != nil {
			return fmt.Errorf("couldn't read %s: %w", f.rel, err)
		}
		n, err := io.CopyBuffer(io.MultiWriter(w, sum, progressWriter(&done, offer.Size, progress)), io.LimitReader(in, f.size), buf)
		in.Close()
		if err != nil {
			return err
		}
		if n != f.size {
			return fmt.Errorf("%s changed size while sending", f.rel)
		}
	}
	if _, err := w.Write(append([]byte{'E'}, sum.Sum(nil)...)); err != nil {
		return err
	}
	if err := w.Flush(); err != nil {
		return err
	}
	return ch.CloseWrite()
}

type pw struct {
	done  *int64
	total int64
	fn    Progress
	last  time.Time
}

func (p *pw) Write(b []byte) (int, error) {
	*p.done += int64(len(b))
	if p.fn != nil && (time.Since(p.last) > 200*time.Millisecond || *p.done == p.total) {
		p.last = time.Now()
		p.fn(*p.done, p.total)
	}
	return len(b), nil
}

func progressWriter(done *int64, total int64, fn Progress) io.Writer {
	return &pw{done: done, total: total, fn: fn}
}

func hashHeader(h hash.Hash, rel string, size int64) {
	h.Write([]byte(rel))
	h.Write([]byte{0})
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(size))
	h.Write(b[:])
}

// ParseOffer reads and checks an offer from the other side.
func ParseOffer(meta []byte) (Offer, error) {
	var o Offer
	if err := json.Unmarshal(meta, &o); err != nil {
		return o, errors.New("bad offer")
	}
	if err := validItemName(o.Name); err != nil {
		return o, err
	}
	if o.Size < 0 || o.Files < 0 || o.Files > maxFiles || (!o.Dir && o.Files != 1) {
		return o, errors.New("bad offer")
	}
	return o, nil
}

// ReceiveItem takes an allowed item into dest. It stops and deletes the
// partial item if more arrives than was offered, and checks a SHA-512 of
// the whole item at the end. Nothing is overwritten: a name that's taken
// gets " (2)", " (3)" and so on.
func ReceiveItem(ch *Channel, o Offer, dest string, progress Progress) (string, error) {
	final, err := receive(ch, o, dest, progress)
	if err != nil {
		_, _ = ch.Write([]byte("ERR " + err.Error()))
	} else {
		_, _ = ch.Write([]byte("OK " + filepath.Base(final)))
	}
	_ = ch.CloseWrite()
	// Wait for the sender to close, so the answer is read before we go.
	_, _ = io.Copy(io.Discard, io.LimitReader(ch, 1<<20))
	_ = ch.Close()
	return final, err
}

func receive(ch *Channel, o Offer, dest string, progress Progress) (string, error) {
	if err := os.MkdirAll(dest, 0o700); err != nil {
		return "", err
	}
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	tmp := filepath.Join(dest, ".ssh-vault-partial-"+hex.EncodeToString(rnd[:]))
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	r := bufio.NewReaderSize(ch, MaxRecord)
	sum := sha512.New()
	var total int64
	files := 0
	for {
		kind, err := r.ReadByte()
		if err != nil {
			return "", errors.New("the transfer stopped before the end")
		}
		if kind == 'E' {
			var want [64]byte
			if _, err := io.ReadFull(r, want[:]); err != nil {
				return "", errors.New("the transfer stopped before the end")
			}
			if total != o.Size || files != o.Files {
				return "", fmt.Errorf("got %d files and %s, but %d files and %s were offered",
					files, HumanSize(total), o.Files, HumanSize(o.Size))
			}
			if subtle.ConstantTimeCompare(sum.Sum(nil), want[:]) != 1 {
				return "", errors.New("the SHA-512 check failed; the item was deleted")
			}
			if _, err := r.ReadByte(); err != io.EOF {
				return "", errors.New("more data arrived than was offered")
			}
			return place(filepath.Join(tmp, o.Name), dest, o.Name)
		}
		if kind != 'F' {
			return "", errors.New("the transfer was malformed")
		}
		var l [2]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", errors.New("the transfer stopped before the end")
		}
		rb := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(r, rb); err != nil {
			return "", errors.New("the transfer stopped before the end")
		}
		var meta [12]byte
		if _, err := io.ReadFull(r, meta[:]); err != nil {
			return "", errors.New("the transfer stopped before the end")
		}
		size := int64(binary.BigEndian.Uint64(meta[:8]))
		mode := fs.FileMode(binary.BigEndian.Uint32(meta[8:])) & 0o755
		rel := string(rb)
		files++
		if files > o.Files {
			return "", errors.New("more files arrived than were offered")
		}
		if size < 0 || total+size > o.Size || total+size < total {
			return "", errors.New("more data arrived than was offered")
		}
		target, err := itemPath(tmp, o, rel)
		if err != nil {
			return "", err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return "", err
		}
		out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode|0o600)
		if err != nil {
			return "", fmt.Errorf("couldn't write %s: %w", rel, err)
		}
		hashHeader(sum, rel, size)
		done := total
		n, err := io.Copy(io.MultiWriter(out, sum, progressWriter(&done, o.Size, progress)), io.LimitReader(r, size))
		cerr := out.Close()
		if err != nil || n != size {
			return "", errors.New("the transfer stopped before the end")
		}
		if cerr != nil {
			return "", cerr
		}
		total += size
	}
}

// itemPath checks a path from the sender stays inside the item.
func itemPath(tmp string, o Offer, rel string) (string, error) {
	bad := fmt.Errorf("refused a file path from the sender: %q", rel)
	if strings.ContainsAny(rel, "\\\x00") {
		return "", bad
	}
	if !o.Dir {
		if rel != o.Name {
			return "", bad
		}
		return filepath.Join(tmp, o.Name), nil
	}
	if !strings.HasPrefix(rel, o.Name+"/") || !filepath.IsLocal(filepath.FromSlash(rel)) {
		return "", bad
	}
	for _, part := range strings.Split(rel, "/") {
		if part == "" || part == "." || part == ".." {
			return "", bad
		}
	}
	return filepath.Join(tmp, filepath.FromSlash(rel)), nil
}

func isDir(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.IsDir()
}

// place moves the finished item to dest under a name nothing else uses.
func place(src, dest, name string) (string, error) {
	if _, err := os.Lstat(src); err != nil {
		// An empty folder: nothing was written yet.
		if err := os.Mkdir(src, 0o700); err != nil {
			return "", err
		}
	}
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	if fi, err := os.Lstat(src); err == nil && fi.IsDir() {
		ext, base = "", name
	}
	for i := 1; i < 10000; i++ {
		cand := name
		if i > 1 {
			cand = fmt.Sprintf("%s (%d)%s", base, i, ext)
		}
		target := filepath.Join(dest, cand)
		if _, err := os.Lstat(target); err == nil {
			continue
		}
		if !isDir(src) {
			// A hard link fails if the name was taken a moment ago, where
			// a rename would replace it.
			if err := os.Link(src, target); err != nil {
				if os.IsExist(err) {
					continue
				}
				return "", err
			}
			_ = os.Remove(src)
			return target, nil
		}
		if err := os.Rename(src, target); err != nil {
			return "", err
		}
		return target, nil
	}
	return "", errors.New("couldn't find a free name")
}
