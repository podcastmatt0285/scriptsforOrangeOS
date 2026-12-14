// Package telemetry gathers what the dashboards show about this device:
// intrusion signals, whether Postgres is exposed, and network counters.
// It uses ss when installed, as the bash version did, and falls back to
// /proc/net where ss is missing (Termux often has no ss). On Android 10
// and later /proc/net can be closed to apps; those checks then count 0.
package telemetry

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var exposedPG = regexp.MustCompile(`(0\.0\.0\.0|\*|\[::\]):5432\b`)

func run(name string, args ...string) (string, bool) {
	if _, err := exec.LookPath(name); err != nil {
		return "", false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		return string(out), len(out) > 0
	}
	return string(out), true
}

// procSockets reads /proc/net/{tcp,tcp6,udp,udp6} and returns, per file,
// the local address/port and state of each row.
type procSock struct {
	allZero bool
	port    int
	state   string
	udp     bool
}

func readProc() []procSock {
	var out []procSock
	for _, f := range []string{"tcp", "tcp6", "udp", "udp6"} {
		fh, err := os.Open("/proc/net/" + f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fh)
		first := true
		for sc.Scan() {
			if first {
				first = false
				continue
			}
			fs := strings.Fields(sc.Text())
			if len(fs) < 4 {
				continue
			}
			local := fs[1]
			i := strings.LastIndexByte(local, ':')
			if i < 0 {
				continue
			}
			port, err := strconv.ParseInt(local[i+1:], 16, 32)
			if err != nil {
				continue
			}
			out = append(out, procSock{
				allZero: strings.Trim(local[:i], "0") == "",
				port:    int(port),
				state:   fs[3],
				udp:     strings.HasPrefix(f, "udp"),
			})
		}
		fh.Close()
	}
	return out
}

// PostgresExposed reports whether something listens on port 5432 on every
// interface (not just loopback).
func PostgresExposed() bool {
	if out, ok := run("ss", "-tuln"); ok {
		return exposedPG.MatchString(out)
	}
	for _, s := range readProc() {
		// 0A = TCP LISTEN; UDP sockets are listed with state 07.
		if s.port == 5432 && s.allZero && (s.state == "0A" || s.udp) {
			return true
		}
	}
	return false
}

// SynRecv counts half-open TCP connections.
func SynRecv() int {
	if out, ok := run("ss", "-tan", "state", "syn-recv"); ok {
		lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
		if len(lines) <= 1 {
			return 0
		}
		return len(lines) - 1
	}
	n := 0
	for _, s := range readProc() {
		if !s.udp && s.state == "03" {
			n++
		}
	}
	return n
}

// ForeignAgent reports whether SSH_AUTH_SOCK points at a socket owned by
// another user. (The bash version compared the owner's name with the
// display username, which raised a false alert after renaming yourself;
// this compares the real user ID.)
func ForeignAgent() bool {
	p := os.Getenv("SSH_AUTH_SOCK")
	if p == "" {
		return false
	}
	fi, err := os.Stat(p)
	if err != nil || fi.Mode()&os.ModeSocket == 0 {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) != os.Getuid()
}

// IntrusionSignals is the bash count_intrusion_signals: Postgres open to
// the network, more than 15 half-open connections, and a foreign SSH agent.
func IntrusionSignals() int {
	n := 0
	if PostgresExposed() {
		n++
	}
	if SynRecv() > 15 {
		n++
	}
	if ForeignAgent() {
		n++
	}
	return n
}

// Listening returns `ss -tulnp`, or `netstat -tuln`, as text.
func Listening() string {
	if out, ok := run("ss", "-tulnp"); ok {
		return out
	}
	if out, ok := run("netstat", "-tuln"); ok {
		return out
	}
	return ""
}

// IfaceCounters is one line of /proc/net/dev.
type IfaceCounters struct {
	Name   string
	RX, TX uint64
}

// NetDev reads /proc/net/dev in file order.
func NetDev() ([]IfaceCounters, error) {
	fh, err := os.Open("/proc/net/dev")
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	var out []IfaceCounters
	sc := bufio.NewScanner(fh)
	for sc.Scan() {
		line := sc.Text()
		i := strings.IndexByte(line, ':')
		if i < 0 {
			continue
		}
		fs := strings.Fields(line[i+1:])
		if len(fs) < 9 {
			continue
		}
		rx, _ := strconv.ParseUint(fs[0], 10, 64)
		tx, _ := strconv.ParseUint(fs[8], 10, 64)
		out = append(out, IfaceCounters{Name: strings.TrimSpace(line[:i]), RX: rx, TX: tx})
	}
	return out, sc.Err()
}

// NetDevReadable reports whether /proc/net/dev can be read.
func NetDevReadable() bool {
	_, err := NetDev()
	return err == nil
}
