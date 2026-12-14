// Command ssh-vault is the Go version of the OrangeOS ssh-vault dashboard.
//
// Phase 1 keeps the bash version's look, keys, files and behaviour: it is
// launched from manage-scripts, reads the same config folders and works
// over plain SSH with the TOTP gate and Vault 512 files.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/core"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/paths"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/telemetry"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/tui"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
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
			fmt.Println("Launch it from manage-scripts. Inside, press ? on any dashboard for help.")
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
	if err := env.EnsureKeys(); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		return 1
	}

	if showStatus {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		fmt.Printf("ssh-vault v%s\n", core.Version)
		fmt.Printf("Operator:   %s@%s\n", env.S.Username, env.S.Device)
		fmt.Printf("Key Epoch:  #%s (%s)\n", env.Keys.Epoch(), env.Keys.MasterFP())
		fmt.Printf("SSH Key FP: %s\n", env.SSHFingerprint())
		fmt.Printf("Crypto:     %s\n", core.CryptoEngine)
		fmt.Printf("Postgres:   %s (%s/%s)\n", env.PostgresStatus(ctx), env.S.PGUser, env.S.PGName)
		fmt.Printf("Alerts:     %d\n", telemetry.IntrusionSignals())
		return 0
	}

	m, err := tui.New(env)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		return 1
	}
	_, err = tea.NewProgram(m, tea.WithAltScreen()).Run()
	// Like the bash trap: a tunnel this run opened ends with it.
	if env.Tunnel.Sock != "" && !dryRun {
		env.CloseTunnel()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		return 1
	}
	if m.FailMessage != "" {
		fmt.Println(m.FailMessage)
	}
	return m.ExitCode
}
