// Package sshx is classic mode: plain hardened OpenSSH for machines that
// don't run the new ssh-vault. It has none of the doors. It builds the same
// ssh options as the bash version, plus a RekeyLimit.
package sshx

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Options are the inputs for the hardened ssh/scp argument list.
type Options struct {
	KnownHosts  string
	KeyPath     string // private key file handed to ssh (-i)
	ControlPath string // ControlMaster socket, if a tunnel is open
	Port        string // SSH port (omitted when 22)
	SCP         bool   // scp uses -P for the port
	// HostKeyAlias names the host in known_hosts. Through the door every
	// host is 127.0.0.1, so each gets its own alias instead.
	HostKeyAlias string
}

// Hardened returns the ssh option list used for every classic connection.
func Hardened(o Options) []string {
	args := []string{
		"-o", "Ciphers=chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
		"-o", "MACs=hmac-sha2-512-etm@openssh.com",
		"-o", "KexAlgorithms=curve25519-sha256,curve25519-sha256@libssh.org,sntrup761x25519-sha512@openssh.com",
		"-o", "HostKeyAlgorithms=ssh-ed25519,rsa-sha2-512",
		"-o", "StrictHostKeyChecking=ask",
		"-o", "UserKnownHostsFile=" + o.KnownHosts,
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"-o", "PermitLocalCommand=no",
		"-o", "IdentitiesOnly=yes",
		"-o", "ExitOnForwardFailure=yes",
		"-o", "ServerAliveInterval=15",
		"-o", "ServerAliveCountMax=3",
		"-o", "ConnectTimeout=10",
		// New in the Go version: SSH's own keys change every 256 MiB or hour.
		"-o", "RekeyLimit=256M 1h",
	}
	if o.HostKeyAlias != "" {
		args = append(args, "-o", "HostKeyAlias="+o.HostKeyAlias)
	}
	if o.KeyPath != "" {
		if _, err := os.Stat(o.KeyPath); err == nil {
			args = append(args, "-i", o.KeyPath)
		}
	}
	if o.ControlPath != "" {
		if fi, err := os.Stat(o.ControlPath); err == nil && fi.Mode()&os.ModeSocket != 0 {
			args = append(args, "-o", "ControlPath="+o.ControlPath)
		}
	}
	if o.Port != "" && o.Port != "22" {
		if o.SCP {
			args = append(args, "-P", o.Port)
		} else {
			args = append(args, "-p", o.Port)
		}
	}
	return args
}

// Have reports whether a program is on PATH.
func Have(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// ShellQuote quotes a string for a POSIX shell on the remote side.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ParseTarget splits "user@host[:port]" into target and port. A bare IPv6
// literal with several colons is left whole.
func ParseTarget(entry string) (target, port string, hasPort bool) {
	entry = strings.TrimSpace(entry)
	i := strings.LastIndex(entry, ":")
	if i <= 0 || strings.Count(entry, ":") > 1 {
		return entry, "22", false
	}
	p := entry[i+1:]
	if _, err := strconv.Atoi(p); err != nil {
		return entry, "22", false
	}
	return entry[:i], p, true
}

// ValidTarget rejects targets that could be read as ssh options or contain
// shell or control characters.
func ValidTarget(t string) bool {
	if t == "" || strings.HasPrefix(t, "-") || len(t) > 255 {
		return false
	}
	for _, r := range t {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("@._-:[]%", r):
		default:
			return false
		}
	}
	return true
}

// ValidPort checks a TCP port number.
func ValidPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n > 0 && n < 65536
}

// GenerateKey makes a new Ed25519 key in OpenSSH format. It returns the
// private key PEM and the authorized_keys line.
func GenerateKey(comment string) (privPEM, pubLine string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	blk, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return "", "", err
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", "", err
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp)))
	if comment != "" {
		line += " " + comment
	}
	return string(pem.EncodeToMemory(blk)), line, nil
}

// Fingerprint returns "SHA256:..." for an authorized_keys line, matching
// ssh-keygen -lf.
func Fingerprint(pubLine string) string {
	if pubLine == "" {
		return "no-ed25519-key"
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pubLine))
	if err != nil {
		return "no-ed25519-key"
	}
	sum := sha256.Sum256(pk.Marshal())
	return "SHA256:" + strings.TrimRight(base64.StdEncoding.EncodeToString(sum[:]), "=")
}

// MaterializeKey writes the private key to a 600 file in runDir so ssh can
// use it, plus the .pub next to it. The run folder is wiped on lock/exit.
func MaterializeKey(runDir, privPEM, pubLine string) (string, error) {
	if privPEM == "" {
		return "", errors.New("no classic-mode key in the vault")
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return "", err
	}
	p := filepath.Join(runDir, "id_ed25519")
	if err := os.WriteFile(p, []byte(privPEM), 0o600); err != nil {
		return "", err
	}
	_ = os.Chmod(p, 0o600)
	_ = os.WriteFile(p+".pub", []byte(pubLine+"\n"), 0o644)
	return p, nil
}

// KnownHost is one pinned host key line, shown as the bash version did.
type KnownHost struct {
	Hosts string
	Type  string
}

// KnownHosts lists the pinned host keys.
func KnownHosts(path string) []KnownHost {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []KnownHost
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) >= 2 && !strings.HasPrefix(fs[0], "#") {
			out = append(out, KnownHost{Hosts: fs[0], Type: fs[1]})
		}
	}
	return out
}

// Tunnel is an open ControlMaster connection with a Postgres port forward.
type Tunnel struct {
	Sock      string
	Target    string
	SSHPort   string
	LocalPort string
	Label     string
	// Alias is the known_hosts name when the tunnel runs through the door.
	Alias string
}

// Active reports whether the tunnel is set.
func (t *Tunnel) Active() bool { return t != nil && t.Sock != "" }

// OpenCommand builds the ssh command that opens the tunnel in the
// background (-fNT). It must run with the terminal so ssh can ask about the
// host key or a password.
func OpenCommand(dataDir string, o Options, target, localPort, remotePG string) (*exec.Cmd, string) {
	sock := filepath.Join(dataDir, "tunnel_"+localPort+".sock")
	_ = os.Remove(sock)
	args := append([]string{"-M", "-S", sock, "-fNT"}, Hardened(o)...)
	args = append(args, "-L", localPort+":127.0.0.1:"+remotePG, "--", target)
	return exec.Command("ssh", args...), sock
}

// Check asks the ControlMaster whether it is still alive.
func (t *Tunnel) Check() bool {
	if !t.Active() {
		return false
	}
	fi, err := os.Stat(t.Sock)
	if err != nil || fi.Mode()&os.ModeSocket == 0 {
		return false
	}
	cmd := exec.Command("ssh", "-S", t.Sock, "-O", "check", t.targetOr())
	cmd.Stdout, cmd.Stderr = nil, nil
	return runQuiet(cmd, 4*time.Second) == nil
}

// Close ends the ControlMaster and removes the socket.
func (t *Tunnel) Close() {
	if t == nil || t.Sock == "" {
		return
	}
	cmd := exec.Command("ssh", "-S", t.Sock, "-O", "exit", t.targetOr())
	_ = runQuiet(cmd, 4*time.Second)
	_ = os.Remove(t.Sock)
}

func (t *Tunnel) targetOr() string {
	if t.Target == "" {
		return "dummy"
	}
	return t.Target
}

// CloseAll ends every tunnel socket in dataDir (Emergency Revoke / Port
// Inspector "close all").
func CloseAll(dataDir string) int {
	matches, _ := filepath.Glob(filepath.Join(dataDir, "tunnel_*.sock"))
	for _, s := range matches {
		_ = runQuiet(exec.Command("ssh", "-S", s, "-O", "exit", "dummy"), 4*time.Second)
		_ = os.Remove(s)
	}
	return len(matches)
}

func runQuiet(cmd *exec.Cmd, timeout time.Duration) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(timeout):
		_ = cmd.Process.Kill()
		<-done
		return fmt.Errorf("timed out")
	}
}

// PushKeyCommand returns ssh-copy-id, or the manual append the bash version
// used when ssh-copy-id is missing.
func PushKeyCommand(knownHosts, pubPath, pubLine, port, target string) *exec.Cmd {
	if Have("ssh-copy-id") {
		return exec.Command("ssh-copy-id", "-i", pubPath, "-o", "UserKnownHostsFile="+knownHosts, "-p", port, "--", target)
	}
	q := ShellQuote(pubLine)
	remote := "mkdir -p ~/.ssh && chmod 700 ~/.ssh && { grep -qxF " + q + " ~/.ssh/authorized_keys 2>/dev/null || echo " + q + " >> ~/.ssh/authorized_keys; } && chmod 600 ~/.ssh/authorized_keys"
	return exec.Command("ssh", "-o", "UserKnownHostsFile="+knownHosts, "-p", port, "--", target, remote)
}

// DoorAlias is the known_hosts name of a host reached through the door.
// Only letters, digits, dot, dash and underscore are kept.
func DoorAlias(host string) string {
	b := []byte("ssh-vault-door-")
	for _, r := range host {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b = append(b, byte(r))
		}
	}
	return string(b)
}

// PushKeyDoorCommand is PushKeyCommand for a host reached through the
// door: user@127.0.0.1 on the door's local port, known as alias.
func PushKeyDoorCommand(knownHosts, pubPath, pubLine, port, user, alias string) *exec.Cmd {
	target := user + "@127.0.0.1"
	o := []string{"-o", "UserKnownHostsFile=" + knownHosts, "-o", "HostKeyAlias=" + alias}
	if Have("ssh-copy-id") {
		args := append([]string{"-i", pubPath}, o...)
		return exec.Command("ssh-copy-id", append(args, "-p", port, "--", target)...)
	}
	q := ShellQuote(pubLine)
	remote := "mkdir -p ~/.ssh && chmod 700 ~/.ssh && { grep -qxF " + q + " ~/.ssh/authorized_keys 2>/dev/null || echo " + q + " >> ~/.ssh/authorized_keys; } && chmod 600 ~/.ssh/authorized_keys"
	return exec.Command("ssh", append(o, "-p", port, "--", target, remote)...)
}

// ShellCommand is an interactive hardened ssh login.
func ShellCommand(o Options, target string) *exec.Cmd {
	args := append(Hardened(o), "-t", "--", target)
	return exec.Command("ssh", args...)
}
