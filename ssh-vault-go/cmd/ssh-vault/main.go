// Command ssh-vault is the Go version of the OrangeOS ssh-vault dashboard.
//
// It keeps the bash version's look and desks, with Door 1 (one
// passphrase-locked vault for everything private, passphrase-sealed .v512
// files, Migrate my vault) and, from phase 3, Doors: file transfer sessions
// between devices on one network through the three-hole door. It is
// launched from manage-scripts; "ssh-vault v512 seal|open <file>" also
// works on its own.
package main

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/core"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/paths"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/telemetry"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/tui"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/v512"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/vault"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) > 0 && args[0] == "v512" {
		return v512Command(args[1:])
	}
	if len(args) == 1 && args[0] == "--manifest" {
		fmt.Print(manageScriptsLines)
		return 0
	}
	if os.Getenv("MANAGE_SCRIPTS_ACTIVE") != "1" {
		fmt.Fprintln(os.Stderr, "Error: ssh-vault must be launched through manage-scripts.")
		return 1
	}
	dryRun, showStatus := false, false
	for _, a := range args {
		switch a {
		case "--dry-run", "-n":
			dryRun = true
		case "--status", "-s":
			showStatus = true
		case "--run":
		case "--version", "-v":
			fmt.Printf("ssh-vault v%s\n", core.Version)
			return 0
		case "--help", "-h":
			fmt.Println("Usage: ssh-vault [--dry-run] [--status] [--run] [--version] [--help]")
			fmt.Println("       ssh-vault v512 seal <file>   seal a file with a passphrase")
			fmt.Println("       ssh-vault v512 open <file>   open a .v512 file")
			fmt.Println("Launch it from manage-scripts. Inside, press ? on any screen for help.")
			return 0
		default:
			fmt.Fprintf(os.Stderr, "Unknown option: %s (use --help for usage)\n", a)
			return 1
		}
	}

	env, err := core.New(paths.Default(), dryRun)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		return 1
	}

	if showStatus {
		// Status never asks for the passphrase, so it shows only what is
		// public: the profile, the SSH fingerprint and Door 1's state.
		fmt.Printf("ssh-vault v%s\n", core.Version)
		fmt.Printf("Operator:   %s@%s\n", env.S.Username, env.S.Device)
		fmt.Printf("Door 1:     %s\n", door1State(env))
		fmt.Printf("SSH Key FP: %s\n", env.SSHFingerprint())
		fmt.Printf("Crypto:     %s\n", core.CryptoEngine)
		fmt.Printf("Postgres:   (settings are inside the vault; open the app to check)\n")
		fmt.Printf("Alerts:     %d\n", telemetry.IntrusionSignals())
		fmt.Printf("Doors:      only inside a running app (press d there)\n")
		return 0
	}

	m, err := tui.New(env)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		return 1
	}
	_, err = tea.NewProgram(m, tea.WithAltScreen()).Run()
	// Like the bash trap: a tunnel this run opened ends with it, and the
	// vault closes (keys out of memory, short-lived files wiped).
	env.Lock()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		return 1
	}
	if m.FailMessage != "" {
		fmt.Println(m.FailMessage)
	}
	return m.ExitCode
}

func door1State(env *core.Env) string {
	switch {
	case env.HasVault():
		if locked, until := env.Lockout().Locked(time.Now()); locked {
			return "LOCKED OUT until " + until.Format("15:04:05") + " (too many wrong passphrases)"
		}
		return "SET UP (locked; passphrase needed)"
	case env.CanMigrate():
		return "NOT SET UP (bash files found: open the app to migrate)"
	}
	return "NOT SET UP (open the app to choose a passphrase)"
}

// readSecretBytes reads a passphrase from the terminal without echo, or a
// line from standard input when it is not a terminal. Callers should wipe
// the returned slice with vault.Wipe once finished.
func readSecretBytes(label string) ([]byte, error) {
	fmt.Fprint(os.Stderr, label+": ")
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		return b, err
	}
	var line []byte
	buf := make([]byte, 1)
	for {
		n, err := os.Stdin.Read(buf)
		if n == 0 || err != nil || buf[0] == '\n' {
			break
		}
		line = append(line, buf[0])
	}
	return bytes.TrimRight(line, "\r"), nil
}

// v512Command is "ssh-vault v512 seal|open <file>".
func v512Command(args []string) int {
	if len(args) != 2 || (args[0] != "seal" && args[0] != "open") {
		fmt.Fprintln(os.Stderr, "Usage: ssh-vault v512 seal <file> | ssh-vault v512 open <file.v512>")
		return 2
	}
	in := args[1]
	if fi, err := os.Stat(in); err != nil || !fi.Mode().IsRegular() {
		fmt.Fprintln(os.Stderr, "Error: no such file:", in)
		return 1
	}
	if args[0] == "seal" {
		out := in + ".v512"
		if _, err := os.Stat(out); err == nil {
			fmt.Fprintln(os.Stderr, "Error: already exists:", out)
			return 1
		}
		p1, err := readSecretBytes(fmt.Sprintf("Sealing passphrase (at least %d characters)", v512.MinSealPass))
		defer vault.Wipe(p1)
		if err != nil {
			return 1
		}
		p2, err := readSecretBytes("Type it again")
		defer vault.Wipe(p2)
		if err != nil {
			return 1
		}
		if subtle.ConstantTimeCompare(p1, p2) != 1 {
			fmt.Fprintln(os.Stderr, "Error: the two passphrases didn't match.")
			return 1
		}
		if err := v512.Seal(in, out, p1); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			return 1
		}
		fmt.Println("Sealed ->", out)
		return 0
	}
	switch v512.Format(in) {
	case 2:
	case 1:
		fmt.Fprintln(os.Stderr, "This is an old bash-version .v512 file. Open it inside ssh-vault (k, then o) after Migrate my vault.")
		return 1
	default:
		fmt.Fprintln(os.Stderr, "Error: not a .v512 file:", in)
		return 1
	}
	out := strings.TrimSuffix(in, ".v512")
	if out == in {
		out = in + ".opened"
	}
	if _, err := os.Stat(out); err == nil {
		fmt.Fprintln(os.Stderr, "Error: already exists:", out)
		return 1
	}
	pw, err := readSecretBytes("Passphrase")
	defer vault.Wipe(pw)
	if err != nil {
		return 1
	}
	if err := v512.Open(in, out, pw); err != nil {
		if errors.Is(err, v512.ErrWrongPass) {
			fmt.Fprintln(os.Stderr, "Error: wrong passphrase, or the file was changed.")
		} else {
			fmt.Fprintln(os.Stderr, "Error:", err)
		}
		return 1
	}
	fmt.Println("Opened ->", out)
	return 0
}
