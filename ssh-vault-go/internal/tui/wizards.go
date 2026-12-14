package tui

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/catalog"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/config"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/core"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/seclog"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/sshx"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/telemetry"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/theme"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/v512"
)

var reNumber = regexp.MustCompile(`^[0-9]+$`)

func bg() context.Context { return context.Background() }

// heading prints a bold title line in a colour, followed by a blank line
// when blank is set (the bash `echo -e "...${RESET}\n"`).
func heading(c *Console, style, text string, blank bool) {
	c.Line("%s%s%s%s", style, theme.Bold, text, theme.Reset)
	if blank {
		c.Line("")
	}
}

func dryRun(c *Console, format string, a ...any) {
	c.Warn("[DRY-RUN] "+format, a...)
}

// --- connect, push key, pairing (main keys c, p, k and desk items) ---

func (m *Model) connectHost(c *Console) {
	e := m.env
	heading(c, c.T.Primary, "◈ CONNECT TO HOST (ENCRYPTED SSH + POSTGRES TUNNEL)", false)
	c.Hint("Links this device to the host and opens its database for you.",
		"Type the host as user@host, for example user@192.168.1.20.",
		"Press Enter on each question to keep the default in [brackets].",
		"First time with this host? Press p on the dashboard first.")
	peers := config.LoadPeers(e.P.SavedPeers)
	if len(peers) > 0 {
		c.Line("\n%sSaved Host Profiles (enter # to quick-connect, or type new user@host):%s", c.T.Accent, theme.Reset)
		for i, p := range peers {
			if p.Legacy {
				lp := p.Target
				if lp == "" {
					lp = "15432"
				}
				c.Line("  %2d. %s (local port %s)", i+1, p.Label, lp)
			} else {
				c.Line("  %2d. %s%s%s -> %s (SSH:%s | DB:%s/%s -> 127.0.0.1:%s)",
					i+1, theme.White, p.Label, theme.Reset, p.Target, p.SSHPort, p.DBUser, p.DBName, p.LocalPort)
			}
		}
	}

	entry := strings.TrimSpace(c.Prompt("Saved Profile # or SSH Target (user@host[:port])", ""))
	if entry == "" {
		return
	}
	var p config.Peer
	if reNumber.MatchString(entry) && len(peers) > 0 {
		n, _ := strconv.Atoi(entry)
		if n < 1 || n > len(peers) {
			c.Err("✗ Invalid profile #%s.", entry)
			return
		}
		p = peers[n-1].Upgrade(e.S.PGUser, e.S.PGName)
	} else {
		target, port, hasPort := sshx.ParseTarget(entry)
		if !hasPort {
			port = c.Prompt("SSH Port", "22")
		}
		p.Target, p.SSHPort = target, strings.TrimSpace(port)
		p.Label = config.Clean(c.Prompt("Profile Label", target))
		c.Hint("", "The next questions are about the host's database.",
			"If you're not sure, press Enter to keep each default.")
		p.RemotePG = strings.TrimSpace(c.Prompt("Remote Postgres Port", "5432"))
		p.LocalPort = strings.TrimSpace(c.Prompt("Local Tunnel Port", "15432"))
		p.DBUser = config.Clean(c.Prompt("Postgres DB User", e.S.PGUser))
		p.DBName = config.Clean(c.Prompt("Postgres DB Name", e.S.PGName))
		if !sshx.ValidTarget(p.Target) || !sshx.ValidPort(p.SSHPort) || !sshx.ValidPort(p.RemotePG) || !sshx.ValidPort(p.LocalPort) {
			c.Err("✗ That host or one of the port numbers isn't valid.")
			return
		}
		pass := c.Secret("Postgres Password (optional, saved to chmod 600 pgpass)")
		if pass != "" && !e.DryRun {
			if err := config.SavePgpass(e.P.Pgpass, "127.0.0.1", p.LocalPort, p.DBName, p.DBUser, pass); err != nil {
				c.Err("✗ Could not save the password: %v", err)
			}
		}
	}
	if !sshx.ValidTarget(p.Target) || !sshx.ValidPort(p.SSHPort) || !sshx.ValidPort(p.RemotePG) || !sshx.ValidPort(p.LocalPort) {
		c.Err("✗ Saved profile #%s isn't valid.", entry)
		return
	}
	if p.Label == "" {
		p.Label = p.Target
	}

	e.S.PGUser, e.S.PGName = p.DBUser, p.DBName
	_ = e.SaveProfile()

	// Switching hosts: end the old tunnel first (bash left it running).
	if e.Tunnel.Sock != "" && !e.DryRun {
		e.CloseTunnel()
	}
	opts := sshx.Options{KnownHosts: e.P.KnownHosts, KeyPath: e.P.SSHKey, Port: p.SSHPort}
	cmd, sock := sshx.OpenCommand(e.P.DataDir, opts, p.Target, p.LocalPort, p.RemotePG)
	if e.DryRun {
		dryRun(c, "%s", strings.Join(cmd.Args, " "))
		e.Tunnel = sshx.Tunnel{}
		return
	}
	if err := c.RunCmd(cmd); err != nil {
		e.Tunnel = sshx.Tunnel{}
		e.Security("ALERT", "Failed SSH tunnel connection to "+p.Target+":"+p.SSHPort)
		c.Err("✗ SSH Connection Failed.")
		c.Mute("Tip: If this is your first time connecting, run 'Push Client SSH Public Key' first.")
		return
	}
	e.Tunnel = sshx.Tunnel{Sock: sock, Target: p.Target, SSHPort: p.SSHPort, LocalPort: p.LocalPort, Label: p.Label}
	if !config.HasPeer(e.P.SavedPeers, p) {
		_ = config.AppendPeer(e.P.SavedPeers, p)
	}
	e.Security("TUNNEL", fmt.Sprintf("Connected encrypted tunnel to %s (%s:%s) on 127.0.0.1:%s", p.Label, p.Target, p.SSHPort, p.LocalPort))
	c.OK("✓ Encrypted Tunnel Active: %s (%s:%s)", p.Label, p.Target, p.SSHPort)
	c.OK("✓ Postgres Loopback Bridge: 127.0.0.1:%s -> %s@%s", p.LocalPort, p.DBUser, p.DBName)
	if (catalog.DB{URI: e.ActivePGURI()}).Ping(bg()) {
		c.OK("✓ Postgres Database Verified ONLINE!")
	} else {
		c.Warn("! Tunnel is up, but Postgres did not respond yet (check remote DB/pgpass).")
	}
	c.Hint("", "Connected. The link stays open until you close it or quit.",
		"Next: desk 1 for files, desk 2 for the host's command line.")
}

func (m *Model) pushKey(c *Console) {
	e := m.env
	if err := e.EnsureKeys(); err != nil {
		c.Err("✗ %v", err)
	}
	heading(c, c.T.Primary, "◈ CLIENT SSH PUBLIC KEY & HOST AUTHORIZATION", true)
	c.Hint("What this does: copies your key (below) to the host, so later",
		"connections log in without a password. Do it once per host.",
		"It asks for the host's normal login password one time.",
		"If it asks 'Are you sure you want to continue connecting',",
		"type yes. That only happens the first time.", "")
	c.Line("%sYour Client Ed25519 Public Key (%s):%s", c.T.Accent, e.P.SSHPubKey, theme.Reset)
	pub := e.PubKey()
	if pub == "" {
		c.Err("✗ No public key found.\n")
		return
	}
	c.Line("%s%s%s\n", theme.White, pub, theme.Reset)
	do := c.Prompt("Push this key to a remote host now via ssh-copy-id? (y/n)", "y")
	if do != "y" && do != "Y" {
		return
	}
	target := strings.TrimSpace(c.Prompt("Remote Host (user@host)", e.Tunnel.Target))
	defPort := e.Tunnel.SSHPort
	if defPort == "" {
		defPort = "22"
	}
	port := strings.TrimSpace(c.Prompt("SSH Port", defPort))
	if target == "" {
		return
	}
	if !sshx.ValidTarget(target) || !sshx.ValidPort(port) {
		c.Err("✗ That host or port isn't valid.")
		return
	}
	cmd := sshx.PushKeyCommand(e.P.KnownHosts, e.P.SSHPubKey, pub, port, target)
	if e.DryRun {
		dryRun(c, "%s", strings.Join(cmd.Args, " "))
	} else if err := c.RunCmd(cmd); err == nil {
		e.Security("KEYPUSH", "Pushed client Ed25519 key to "+target+":"+port)
		if !sshx.Have("ssh-copy-id") {
			c.OK("✓ Public key appended to %s:~/.ssh/authorized_keys", target)
		}
	}
	c.Hint("", "If that worked, press c on the dashboard to connect.")
}

func (m *Model) vaultPairing(c *Console) {
	e := m.env
	heading(c, c.T.Primary, "◈ VAULT 512 SYMMETRIC KEY PAIRING (HOST <-> CLIENT)", false)
	c.Mute("Host and Client must share the same 512-bit key epoch to encrypt/decrypt .v512 files.\n")
	c.Hint("Only needed if you'll share .v512 encrypted files.",
		"Not needed for connecting, remote shell or plain files.",
		"Step 1, on the HOST: open this screen, press e, copy the line.",
		"Step 2, on the CLIENT: open this screen, press i, paste it.", "")
	c.Line("[e] Export Host Vault Key Bundle (run on Host, copy to Client)")
	c.Line("[i] Import Host Vault Key Bundle (run on Client, paste from Host)")
	c.Line("[q] Back")
	ch := c.Key()
	c.Out("\n")
	switch ch {
	case "e", "E":
		bundle, err := e.Keys.ExportBundle()
		if err != nil {
			c.Err("✗ %v", err)
			return
		}
		c.Line("\n%sCopy this single-line bundle to your Client device:%s\n", c.T.Accent, theme.Reset)
		c.Line("%s%s%s\n", theme.White, bundle, theme.Reset)
		if where := core.Clipboard(bundle); where != "" {
			c.OK("✓ Copied to %s clipboard.", where)
		}
		c.Hint("", "Next: on the client, open Pair Vault 512, press i, paste this.",
			"Keep this line private: it opens your .v512 files.")
	case "i", "I":
		c.Hint("Paste the line the host showed when you pressed e there.",
			"This replaces this device's file key. The old one is archived.")
		pasted := c.Prompt("Paste VAULT512_BUNDLE string", "")
		if pasted == "" {
			return
		}
		b, err := v512.ParseBundle(pasted)
		if err != nil {
			c.Err("✗ %v", err)
			return
		}
		if e.DryRun {
			dryRun(c, "Would import Host Vault Key Epoch #%s (%s)", b.Epoch, b.Check)
			return
		}
		if err := e.Keys.ImportBundle(b); err != nil {
			c.Err("✗ %v", err)
			return
		}
		e.Security("PAIRING", fmt.Sprintf("Imported Host Vault 512 Key Bundle Epoch #%s (%s)", b.Epoch, e.Keys.MasterFP()))
		c.OK("✓ Host Vault Key Bundle Imported! Active Epoch #%s (%s)", b.Epoch, e.Keys.MasterFP())
	}
}

// --- desk 1: data transfer & hosting ---

func (m *Model) dataAction(i int) tea.Cmd {
	switch i {
	case 0:
		return m.wizard(m.connectHost)
	case 1:
		return m.wizard(m.pushKey)
	case 2:
		return m.wizard(m.vaultPairing)
	case 3:
		return m.wizard(m.hostPublish)
	case 4:
		return m.wizard(m.catalogDownload)
	case 5:
		return m.wizard(m.streamMedia)
	case 6:
		return m.wizard(m.closeTunnel)
	}
	return nil
}

func (m *Model) activeURI() string {
	m.env.CheckTunnel()
	return m.env.ActivePGURI()
}

func (m *Model) hostPublish(c *Console) {
	e := m.env
	uri := m.activeURI()
	heading(c, c.T.Primary, "◈ HOST & SEAL FILE / FOLDER / MEDIA", false)
	home, _ := os.UserHomeDir()
	c.Hint("Use this on the machine that keeps the file (the host).",
		"It adds the file to the list other devices download from.",
		"Saying y to encrypt makes a .v512 copy that only paired",
		"devices can open. Type a full path, e.g. "+home+"/Music/song.mp3")
	if uri == "" {
		uri = strings.TrimSpace(c.Prompt("Postgres URI", "postgresql://"+e.S.PGUser+"@127.0.0.1:5432/"+e.S.PGName))
		e.S.PGURL = config.Clean(uri)
		uri = e.S.PGURL
		if !e.DryRun {
			_ = config.SaveHostConf(e.P.HostConf, e.S.PGURL)
			if err := (catalog.DB{URI: uri}).InitSchema(bg()); err != nil {
				c.Warn("! Could not set up the catalog tables: %v", err)
			}
		}
	}
	fpath := strings.TrimSpace(c.Prompt("Path to host", ""))
	fi, err := os.Stat(fpath)
	if fpath == "" || err != nil {
		c.Err("✗ Path does not exist.")
		return
	}
	if abs, err := filepath.Abs(fpath); err == nil {
		fpath = abs
	}
	ftype := config.Clean(c.Prompt("Item type (file/folder/media)", "file"))
	seal := c.Prompt("Encrypt with Triple-Layer 512 (.v512)? (y/n)", "y")
	final, enc := fpath, false
	if seal == "y" || seal == "Y" {
		if fi.IsDir() {
			tarPath := strings.TrimRight(fpath, "/") + ".tar.gz"
			if e.DryRun {
				final, enc = tarPath+".v512", true
			} else if err := tarDir(fpath, tarPath); err != nil {
				c.Err("✗ Could not pack the folder: %v", err)
			} else {
				if err := e.Keys.Encrypt(tarPath, tarPath+".v512"); err == nil {
					final, enc = tarPath+".v512", true
				} else {
					c.Err("✗ Encryption failed: %v", err)
				}
				_ = os.Remove(tarPath)
			}
		} else if fi.Mode().IsRegular() {
			if e.DryRun {
				final, enc = fpath+".v512", true
			} else if err := e.Keys.Encrypt(fpath, fpath+".v512"); err == nil {
				final, enc = fpath+".v512", true
			} else {
				c.Err("✗ Encryption failed: %v", err)
			}
		}
	}
	name := filepath.Base(final)
	ep, _ := strconv.Atoi(e.Keys.Epoch())
	size := pathSize(final)
	encS := strings.ToUpper(strconv.FormatBool(enc))
	if e.DryRun {
		dryRun(c, "Would host '%s' (enc=%s, ep=%d, size=%dB)", name, encS, ep, size)
		return
	}
	db := catalog.DB{URI: uri}
	err = db.Publish(bg(), catalog.HostedItem{Owner: e.S.Username, Name: name, Path: final, Type: ftype, Encrypted: enc, Epoch: ep, Size: size})
	if err != nil {
		c.Err("✗ Failed to insert '%s' into Postgres catalog. (%v)", name, err)
		return
	}
	e.Audit(uri, "HOST_PUBLISH", fmt.Sprintf("%s (enc=%s, ep=%d)", name, encS, ep))
	c.OK("✓ Hosted '%s' in Postgres catalog.", name)
}

func (m *Model) catalogDownload(c *Console) {
	e := m.env
	uri := m.activeURI()
	heading(c, c.T.Primary, "◈ HOSTED CATALOG & SECURE DOWNLOAD", true)
	if uri == "" {
		c.Warn("Connect to a host first so the Postgres catalog is reachable.")
		return
	}
	c.Hint("Files the host has shared. Type the number in the id column",
		"to download it to "+e.P.Downloads,
		".v512 files unlock by themselves if you paired with the host.")
	db := catalog.DB{URI: uri}
	if t, err := db.ListHosted(bg()); err != nil {
		c.Err("✗ %v", err)
	} else {
		c.Out(t.Format())
	}
	did := strings.TrimSpace(c.Prompt("Enter Item ID to download (blank to cancel)", ""))
	if !reNumber.MatchString(did) {
		return
	}
	if e.Tunnel.Target == "" {
		c.Warn("Active SSH tunnel required for SCP download (connect to host first).")
		return
	}
	id, _ := strconv.ParseInt(did, 10, 64)
	rpath, _, found, err := db.Item(bg(), id)
	if err != nil || !found || rpath == "" {
		c.Warn("Item ID #%s not found.", did)
		return
	}
	safe := safeName(filepath.Base(rpath))
	if safe == "" {
		safe = "vault_item_" + did
	}
	dest := filepath.Join(e.P.Downloads, safe)
	args := append([]string{"-r"}, e.SSHOptions(true)...)
	args = append(args, "--", e.Tunnel.Target+":"+remotePath(rpath), dest)
	if e.DryRun {
		dryRun(c, "scp %s", strings.Join(args, " "))
		return
	}
	if err := c.RunCmd(exec.Command("scp", args...)); err != nil {
		c.Err("✗ SCP download failed.")
		return
	}
	e.Audit(uri, "DOWNLOAD", rpath)
	c.OK("✓ Saved to %s", dest)
	if !strings.HasSuffix(dest, ".v512") {
		return
	}
	out := strings.TrimSuffix(dest, ".v512")
	if err := e.Keys.Decrypt(dest, out); err != nil {
		c.Err("✗ Decryption failed (import Host's Vault 512 Key Bundle first).")
		return
	}
	c.OK("✓ Auto-decrypted -> %s", out)
	if strings.HasSuffix(out, ".tar.gz") {
		if err := untar(out, e.P.Downloads); err == nil {
			c.OK("✓ Extracted archive to %s", e.P.Downloads)
		} else {
			c.Warn("! Could not extract the archive: %v", err)
		}
	}
}

func (m *Model) streamMedia(c *Console) {
	e := m.env
	uri := m.activeURI()
	heading(c, c.T.Primary, "◈ STREAM MEDIA OVER ENCRYPTED SSH PIPE", true)
	c.Hint("Plays a song or video straight from the host, without saving it.",
		"Needs mpv, ffplay or vlc on this device. Type the id to play.", "")
	if uri == "" || e.Tunnel.Target == "" {
		c.Warn("Requires an active SSH tunnel to host.")
		return
	}
	db := catalog.DB{URI: uri}
	if t, err := db.ListMedia(bg()); err != nil {
		c.Err("✗ %v", err)
	} else {
		c.Out(t.Format())
	}
	mid := strings.TrimSpace(c.Prompt("Media ID to stream", ""))
	if !reNumber.MatchString(mid) {
		return
	}
	id, _ := strconv.ParseInt(mid, 10, 64)
	rpath, enc, found, err := db.Item(bg(), id)
	switch {
	case err != nil || !found || rpath == "":
		c.Warn("Media ID #%s not found.", mid)
		return
	case enc || strings.HasSuffix(rpath, ".v512"):
		c.Warn("Media is .v512 encrypted; use Catalog Download to decrypt before playback.")
		return
	}
	player := ""
	for _, p := range []string{"mpv", "ffplay", "vlc"} {
		if sshx.Have(p) {
			player = p
			break
		}
	}
	if player == "" {
		c.Err("✗ No supported media player found (mpv, ffplay, or vlc).")
		return
	}
	e.Audit(uri, "STREAM", rpath)
	args := append(e.SSHOptions(false), "--", e.Tunnel.Target, "cat "+sshx.ShellQuote(rpath))
	if e.DryRun {
		dryRun(c, "ssh %s | %s -", strings.Join(args, " "), player)
		return
	}
	src := exec.Command("ssh", args...)
	play := exec.Command(player, "-")
	pipe, err := src.StdoutPipe()
	if err != nil {
		c.Err("✗ %v", err)
		return
	}
	src.Stderr = c.errw
	play.Stdin = pipe
	play.Stdout, play.Stderr = c.out, c.errw
	if err := src.Start(); err != nil {
		c.Err("✗ %v", err)
		return
	}
	_ = play.Run()
	_ = src.Process.Kill()
	_ = src.Wait()
}

func (m *Model) closeTunnel(c *Console) {
	e := m.env
	if e.Tunnel.Sock == "" {
		c.Mute("No active tunnel to close.")
		return
	}
	target := e.Tunnel.Target
	e.CloseTunnel()
	e.Security("TUNNEL", "Closed tunnel to "+target)
	c.OK("✓ Data tunnel closed.")
}

// --- desk 2: remote control ---

func (m *Model) remoteAction(i int) tea.Cmd {
	switch i {
	case 0:
		return m.wizard(m.remoteShell)
	case 1:
		return m.wizard(m.remoteTmux)
	case 2:
		return m.wizard(m.requestControl)
	case 3:
		return m.wizard(m.approvalGate)
	case 4:
		return m.wizard(m.singleCommand)
	case 5:
		return m.wizard(m.revokeAll)
	}
	return nil
}

// checkApproval is the bash check_remote_approval.
func (m *Model) checkApproval(c *Console, mode string) bool {
	e := m.env
	if !e.S.RequireApproval {
		return true
	}
	uri := m.activeURI()
	if uri == "" {
		c.Err("✗ Approval Gate is ON, but Postgres tunnel is offline.")
		return false
	}
	ok, _ := catalog.DB{URI: uri}.Approved(bg(), e.S.Username, mode)
	if !ok {
		c.Warn("✗ Host approval required for mode '%s'. Submit a request first (Option 3).", mode)
	}
	return ok
}

func (m *Model) remoteTarget(c *Console) string {
	t := m.env.Tunnel.Target
	if t == "" {
		t = strings.TrimSpace(c.Prompt("Remote SSH target (user@host)", ""))
	}
	if t != "" && !sshx.ValidTarget(t) {
		c.Err("✗ That host isn't valid.")
		return ""
	}
	return t
}

func (m *Model) remoteShell(c *Console) {
	e := m.env
	if !m.checkApproval(c, "shell") {
		return
	}
	target := m.remoteTarget(c)
	if target == "" {
		return
	}
	c.Hint("Opening the host's command line. Type exit to come back here.")
	e.Security("REMOTE", "Opening interactive hardened shell -> "+target)
	args := append(e.SSHOptions(false), "--", target)
	if e.DryRun {
		dryRun(c, "ssh %s", strings.Join(args, " "))
		return
	}
	_ = c.RunCmd(exec.Command("ssh", args...))
}

func (m *Model) remoteTmux(c *Console) {
	e := m.env
	if !m.checkApproval(c, "tmux") {
		return
	}
	target := m.remoteTarget(c)
	sess := strings.ReplaceAll(c.Prompt("tmux session name", "orangevault"), "'", "")
	if target == "" {
		return
	}
	c.Hint("To leave but keep it running: press Ctrl-b, then d.",
		"Use the same session name later to pick up where you left off.")
	e.Security("REMOTE", "Attaching tmux '"+sess+"' on "+target)
	args := append([]string{"-t"}, e.SSHOptions(false)...)
	args = append(args, "--", target, "tmux new -As "+sshx.ShellQuote(sess))
	if e.DryRun {
		dryRun(c, "ssh %s", strings.Join(args, " "))
		return
	}
	_ = c.RunCmd(exec.Command("ssh", args...))
}

func (m *Model) requestControl(c *Console) {
	e := m.env
	uri := m.activeURI()
	if uri == "" {
		c.Warn("Connect to host Postgres tunnel first.")
		return
	}
	c.Hint("Only needed when the host has its Approval Gate ON.",
		"Pick the mode you want to use; the host then approves it.",
		"After approval, open that option again from this desk.")
	mode := strings.TrimSpace(c.Prompt("Session mode (shell / tmux / command)", "shell"))
	payload := c.Prompt("Optional command payload", "")
	if err := (catalog.DB{URI: uri}).RequestControl(bg(), e.S.Username, mode, payload); err != nil {
		c.Err("✗ Could not queue the request: %v", err)
		return
	}
	e.Audit(uri, "REMOTE_REQ", "Mode="+mode)
	c.OK("✓ Remote control request queued for host approval.")
}

func (m *Model) approvalGate(c *Console) {
	e := m.env
	uri := m.activeURI()
	if uri == "" {
		c.Warn("Postgres not connected.")
		return
	}
	db := catalog.DB{URI: uri}
	heading(c, c.T.Accent, "Incoming Remote Control Requests:", true)
	c.Hint("Use this on the host. Press a, then type the id to let that",
		"device in, or d to say no. pending = waiting for you.", "")
	if t, err := db.ListRequests(bg()); err != nil {
		c.Err("✗ %v", err)
	} else {
		c.Out(t.Format())
	}
	c.Line("\n[a] Approve ID   [d] Deny ID   [q] Back")
	status, label, event := "", "", ""
	switch c.Key() {
	case "a", "A":
		status, label, event = "approved", "Request ID to APPROVE", "REMOTE_APPROVE"
	case "d", "D":
		status, label, event = "denied", "Request ID to DENY", "REMOTE_DENY"
	default:
		return
	}
	rid := strings.TrimSpace(c.Prompt(label, ""))
	if !reNumber.MatchString(rid) {
		return
	}
	id, _ := strconv.ParseInt(rid, 10, 64)
	changed, err := db.SetRequest(bg(), id, status)
	switch {
	case err != nil:
		c.Err("✗ %v", err)
	case !changed:
		c.Warn("Request #%s not found.", rid)
	default:
		e.Audit(uri, event, "#"+rid)
		c.OK("✓ Request #%s %s.", rid, status)
	}
}

func (m *Model) singleCommand(c *Console) {
	e := m.env
	if !m.checkApproval(c, "command") {
		return
	}
	target := m.remoteTarget(c)
	c.Hint("Type one command, e.g. df -h. It runs on the host and the",
		"result prints here.")
	rcmd := c.Prompt("Single command to execute remotely", "")
	if target == "" || strings.TrimSpace(rcmd) == "" {
		return
	}
	e.Security("REMOTE_CMD", "Target="+target+" Cmd="+rcmd)
	if e.DryRun {
		return
	}
	args := append(e.SSHOptions(false), "--", target, rcmd)
	_ = c.RunCmd(exec.Command("ssh", args...))
}

func (m *Model) revokeAll(c *Console) {
	e := m.env
	heading(c, theme.Err, "⚡ REVOKING ALL TUNNELS & REMOTE SESSIONS", false)
	sshx.CloseAll(e.P.DataDir)
	e.Tunnel = sshx.Tunnel{}
	e.Security("LOCKDOWN", "Revoked all active remote control tunnels")
	c.OK("✓ All remote control channels terminated.")
}

// --- desk 3: security ---

func (m *Model) securityAction(i int) tea.Cmd {
	switch i {
	case 0:
		return m.wizard(m.portInspector)
	case 1:
		return m.wizard(m.savedProfiles)
	case 2:
		if telemetry.NetDevReadable() {
			return m.startTraffic()
		}
		return m.wizard(func(c *Console) { c.Warn("/proc/net/dev unavailable.") })
	case 3:
		return m.wizard(m.postgresHealth)
	case 4:
		return m.wizard(m.deviceTelemetry)
	case 5:
		return m.wizard(m.vaultPairing)
	case 6:
		return m.wizard(m.scramble)
	case 7:
		return m.wizard(m.intruderResponse)
	}
	return nil
}

func (m *Model) portInspector(c *Console) {
	e := m.env
	heading(c, c.T.Alt, "◈ LISTENING PORTS & ACTIVE CONNECTIONS", true)
	c.Out(telemetry.Listening())
	c.Line("\n%sActions:%s [c] Close all local vault tunnels  [k] Kill PID  [q] Back", c.T.Accent, theme.Reset)
	c.Hint("k stops a program by its pid number (shown as pid= in the list).")
	switch c.Key() {
	case "c", "C":
		sshx.CloseAll(e.P.DataDir)
		e.Tunnel = sshx.Tunnel{}
		c.OK("\n✓ All vault tunnels closed.")
	case "k", "K":
		s := strings.TrimSpace(c.Prompt("PID to terminate", ""))
		pid, err := strconv.Atoi(s)
		if err != nil || !reNumber.MatchString(s) || pid <= 1 || pid == os.Getpid() {
			return
		}
		if syscall.Kill(pid, syscall.SIGTERM) == nil {
			e.Security("KILL", "Terminated PID "+s)
		}
	}
}

func (m *Model) savedProfiles(c *Console) {
	e := m.env
	heading(c, c.T.Alt, "◈ SAVED HOST PROFILES, SSH PUBKEY & KNOWN HOSTS", true)
	c.Line("%sSaved Host Profiles:%s", c.T.Accent, theme.Reset)
	peers := config.LoadPeers(e.P.SavedPeers)
	if len(peers) == 0 {
		c.Line("  (No saved profiles yet)")
	}
	for i, p := range peers {
		rec := p.Record()
		if p.Legacy {
			rec = p.Label + "|" + p.Target
		}
		c.Line("%2d. %s", i+1, seclog.Sanitize(rec))
	}
	c.Line("\n%sPinned Host Keys (%s):%s", c.T.Accent, e.P.KnownHosts, theme.Reset)
	kh := sshx.KnownHosts(e.P.KnownHosts)
	if len(kh) == 0 {
		c.Line("  (None pinned)")
	}
	for _, h := range kh {
		c.Line("  %s (%s)", seclog.Sanitize(h.Hosts), seclog.Sanitize(h.Type))
	}
	c.Line("\n[p] Push/View Client SSH Public Key  [r] Remove saved profile #  [q] Back")
	c.Hint("Pinned host keys are how ssh-vault knows it's the same host as",
		"last time. r removes a saved host by its number above.")
	ch := c.Key()
	c.Out("\n")
	switch ch {
	case "p", "P":
		m.pushKey(c)
	case "r", "R":
		s := strings.TrimSpace(c.Prompt("Line number to remove", ""))
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 {
			c.Err("✗ Invalid line number.")
			return
		}
		if ok, _ := config.RemovePeer(e.P.SavedPeers, n); ok {
			c.OK("✓ Removed profile #%d.", n)
		} else {
			c.Err("✗ Invalid line number.")
		}
	}
}

func (m *Model) postgresHealth(c *Console) {
	e := m.env
	uri := m.activeURI()
	heading(c, c.T.Alt, "◈ POSTGRES STATUS & ACTIVE BACKENDS", true)
	shown := uri
	if shown == "" {
		shown = "Not configured"
	}
	c.Line("URI: %s%s%s", theme.White, shown, theme.Reset)
	c.Line("Status: %s%s%s\n", c.T.Accent, e.PostgresStatus(bg()), theme.Reset)
	if uri == "" {
		return
	}
	if t, err := (catalog.DB{URI: uri}).Backends(bg()); err != nil {
		c.Err("✗ %v", err)
	} else {
		c.Out(t.Format())
	}
}

func (m *Model) deviceTelemetry(c *Console) {
	e := m.env
	heading(c, c.T.Alt, "◈ CONNECTED DEVICE CPU & RAM TELEMETRY", true)
	target := e.Tunnel.Target
	if target == "" {
		target = strings.TrimSpace(c.Prompt("Target SSH node (blank = local device)", ""))
	}
	if target == "" {
		c.Line("%sLocal Node (%s):%s", c.T.Accent, e.S.Device, theme.Reset)
		_ = c.RunCmd(exec.Command("uptime"))
		if err := c.RunCmd(exec.Command("free", "-h")); err != nil {
			if b, err := os.ReadFile("/proc/meminfo"); err == nil {
				lines := strings.SplitN(string(b), "\n", 6)
				if len(lines) > 5 {
					lines = lines[:5]
				}
				c.Line("%s", strings.Join(lines, "\n"))
			}
		}
		return
	}
	if !sshx.ValidTarget(target) {
		c.Err("✗ That host isn't valid.")
		return
	}
	c.Line("%sRemote Node (%s):%s", c.T.Accent, target, theme.Reset)
	args := append(e.SSHOptions(false), "--", target, "hostname; uptime; free -h 2>/dev/null || head -n 5 /proc/meminfo; df -h / | tail -n 1")
	_ = c.RunCmd(exec.Command("ssh", args...))
}

func (m *Model) scramble(c *Console) {
	e := m.env
	heading(c, c.T.Primary, "⚡ SCRAMBLE KEYS (TRIPLE-LAYER 512 EPOCH ROTATION)", true)
	if err := e.Keys.Ensure(); err != nil {
		c.Err("✗ %v", err)
		return
	}
	cur, oldFP := e.Keys.Epoch(), e.Keys.MasterFP()
	if e.DryRun {
		n, _ := strconv.Atoi(cur)
		dryRun(c, "Would scramble Epoch %s (%s) -> Epoch %d + re-sign Ed25519", cur, oldFP, n+1)
		return
	}
	oldEp, newEp, err := e.Keys.Scramble(e.P.SSHKey, e.P.SSHPubKey)
	if err != nil {
		c.Err("✗ %v", err)
		return
	}
	if fp, err := e.ResignSSH(strconv.Itoa(newEp)); err != nil {
		c.Err("✗ %v", err)
	} else {
		c.OK("✓ New Ed25519 Key Signed: %s", fp)
	}
	newFP := e.Keys.MasterFP()
	e.Security("ROTATE", fmt.Sprintf("Scrambled 512-Vault Epoch %d (%s) -> %d (%s)", oldEp, oldFP, newEp, newFP))
	c.OK("✓ Keys Scrambled & Rotated! Epoch #%d (%s)", newEp, newFP)
	c.Hint("", "This device now has a new file key and a new SSH key.",
		"Next: press p on the dashboard for each host (they don't know",
		"the new key yet), and pair .v512 again with your other devices.",
		"Older .v512 files still open on this device.")
}

func (m *Model) intruderResponse(c *Console) {
	e := m.env
	heading(c, theme.Err, "◈ KEY RE-SIGNING & INTRUDER RESPONSE", true)
	c.Line("[s] Force New Ed25519 Key Signing   [b] Ban & Block IP   [r] File Incident Report   [l] View Logs")
	c.Hint("After s, press p on the dashboard for each host again.",
		"b blocks an IP address from reaching this device. r writes a",
		"note in your incident log. l shows recent security events.")
	ch := c.Key()
	c.Out("\n")
	switch ch {
	case "s", "S":
		if e.DryRun {
			dryRun(c, "Would generate fresh Ed25519 keypair for %s@%s", e.S.Username, e.S.Device)
			return
		}
		fp, err := e.ResignSSH("")
		if err != nil {
			c.Err("✗ %v", err)
			return
		}
		c.OK("✓ New Ed25519 Key Signed: %s", fp)
	case "b", "B":
		ip := strings.TrimSpace(c.Prompt("IP address to BAN & BLOCK", ""))
		if !seclog.ValidIP(ip) {
			c.Err("✗ Invalid IP address format.")
			return
		}
		if e.DryRun {
			dryRun(c, "Would ban %s", ip)
			return
		}
		if cmd, how := seclog.SystemBanCommand(ip); cmd != nil {
			if c.RunCmd(cmd) == nil {
				e.Security("BAN", "Banned "+ip+" via "+how)
			}
			return
		}
		if err := seclog.LocalBlock(e.P.BlockedIPs, ip); err != nil {
			c.Err("✗ %v", err)
			return
		}
		e.Security("BAN", "Added "+ip+" to local blocklist ("+e.P.BlockedIPs+")")
		c.OK("✓ Recorded %s in local blocklist (%s).", ip, e.P.BlockedIPs)
	case "r", "R":
		actor := c.Prompt("Suspect IP / Actor", "")
		desc := c.Prompt("Incident details", "")
		seclog.Report(e.P.ReportLog, actor, desc)
		e.Security("REPORT", "Incident filed against "+actor+": "+desc)
		c.OK("✓ Incident report recorded to %s", e.P.ReportLog)
	case "l", "L":
		c.Line("\n%sSecurity Log:%s", c.T.Accent, theme.Reset)
		for _, l := range seclog.Tail(e.P.SecurityLog, 15) {
			c.Line("%s", l)
		}
		c.Line("\n%sIncident Reports:%s", c.T.Accent, theme.Reset)
		for _, l := range seclog.Tail(e.P.ReportLog, 10) {
			c.Line("%s", l)
		}
	}
}

// --- desk 4: settings ---

func (m *Model) settingsAction(i int) tea.Cmd {
	e := m.env
	s := &e.S
	switch i {
	case 0:
		s.Theme = theme.Next(s.Theme)
		_ = e.SaveProfile()
		m.setStatus("✓ Theme switched to " + s.Theme + ".")
	case 1:
		if s.FontStyle == "nerd" {
			s.FontStyle = "ascii"
		} else {
			s.FontStyle = "nerd"
		}
		_ = e.SaveProfile()
		m.setStatus("✓ Glyph mode set to " + s.FontStyle + ".")
	case 2:
		return m.run(false, func(c *Console) {
			s.Username = nonEmpty(config.Clean(c.Prompt("New Username", s.Username)), s.Username)
			s.Device = nonEmpty(config.Clean(c.Prompt("New Device Name", s.Device)), s.Device)
			_ = e.SaveProfile()
			m.setStatus("✓ Operator identity updated.")
		})
	case 3:
		return m.run(false, func(c *Console) {
			s.Bio = config.Clean(c.Prompt("Operator Bio", s.Bio))
			s.Avatar = config.Clean(c.Prompt("Avatar Badge or Image Path", s.Avatar))
			_ = e.SaveProfile()
			m.setStatus("✓ Profile updated.")
		})
	case 4:
		s.TwoFA = !s.TwoFA
		_ = e.SaveProfile()
		m.setStatus("✓ Startup 2FA Gate toggled.")
	case 5:
		s.RequireApproval = !s.RequireApproval
		_ = e.SaveProfile()
		m.setStatus("✓ Remote Control Approval Gate toggled.")
	case 6:
		return m.run(false, func(c *Console) {
			s.PGUser = nonEmpty(config.Clean(c.Prompt("Postgres DB Role/User", s.PGUser)), s.PGUser)
			s.PGName = nonEmpty(config.Clean(c.Prompt("Postgres DB Name", s.PGName)), s.PGName)
			if pass := c.Secret("Postgres Password for 127.0.0.1 (blank to skip)"); pass != "" && !e.DryRun {
				_ = config.SavePgpass(e.P.Pgpass, "127.0.0.1", "*", s.PGName, s.PGUser, pass)
			}
			_ = e.SaveProfile()
			m.setStatus("✓ Tunnel DB target set to " + s.PGUser + "@" + s.PGName + ".")
		})
	case 7:
		return m.run(false, func(c *Console) {
			def := s.PGURL
			if def == "" {
				def = "postgresql://" + s.PGUser + "@127.0.0.1:5432/" + s.PGName
			}
			s.PGURL = config.Clean(c.Prompt("Default Local Postgres URI", def))
			_ = config.SaveHostConf(e.P.HostConf, s.PGURL)
			m.setStatus("✓ Postgres URI saved.")
		})
	}
	return nil
}

func nonEmpty(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

// --- file helpers ---

func safeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if out == "." || out == ".." {
		return ""
	}
	return out
}

// remotePath leaves a plain path as is, which both the SFTP and the legacy
// scp protocol read the same way, and shell-quotes anything else as the
// bash version did.
func remotePath(p string) string {
	plain := regexp.MustCompile(`^[A-Za-z0-9._/~+-]+$`)
	if plain.MatchString(p) {
		return p
	}
	return sshx.ShellQuote(p)
}

func pathSize(p string) int64 {
	fi, err := os.Lstat(p)
	if err != nil {
		return 0
	}
	if !fi.IsDir() {
		return fi.Size()
	}
	var n int64
	_ = filepath.WalkDir(p, func(_ string, d fs.DirEntry, err error) error {
		if err == nil {
			if info, err := d.Info(); err == nil {
				n += info.Size()
			}
		}
		return nil
	})
	return n
}

// tarDir is `tar -czf out -C dirname(dir) basename(dir)`.
func tarDir(dir, out string) (err error) {
	f, err := os.OpenFile(out, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(out)
		}
	}()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	parent := filepath.Dir(dir)
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		link := ""
		if info.Mode()&os.ModeSymlink != 0 {
			if link, err = os.Readlink(path); err != nil {
				return err
			}
		}
		hdr, err := tar.FileInfoHeader(info, link)
		if err != nil {
			return nil // sockets and the like are skipped, as tar warns and goes on
		}
		rel, _ := filepath.Rel(parent, path)
		hdr.Name = filepath.ToSlash(rel)
		if info.IsDir() {
			hdr.Name += "/"
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			src, err := os.Open(path)
			if err != nil {
				return err
			}
			_, err = io.Copy(tw, src)
			src.Close()
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

// untar extracts a .tar.gz into dir, refusing any entry that would land
// outside it (absolute names, "..", or links that point out).
func untar(archive, dir string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	root, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	inside := func(p string) bool {
		return p == root || strings.HasPrefix(p, root+string(os.PathSeparator))
	}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		name := filepath.FromSlash(hdr.Name)
		if filepath.IsAbs(name) {
			return fmt.Errorf("archive entry %q has an absolute path", hdr.Name)
		}
		target := filepath.Join(root, name)
		if !inside(target) {
			return fmt.Errorf("archive entry %q points outside the folder", hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o700); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return err
			}
			if fi, err := os.Lstat(target); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("archive entry %q would write through a link", hdr.Name)
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, os.FileMode(hdr.Mode)&0o755|0o600)
			if err != nil {
				return err
			}
			_, err = io.Copy(out, tr)
			out.Close()
			if err != nil {
				return err
			}
		case tar.TypeSymlink:
			dest := hdr.Linkname
			if !filepath.IsAbs(dest) {
				dest = filepath.Join(filepath.Dir(target), dest)
			}
			if filepath.IsAbs(hdr.Linkname) || !inside(filepath.Clean(dest)) {
				continue // links that leave the folder are skipped
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return err
			}
			_ = os.Remove(target)
			if err := os.Symlink(hdr.Linkname, target); err != nil {
				return err
			}
		}
	}
}
