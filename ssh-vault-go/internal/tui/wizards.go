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
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/seclog"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/sshx"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/telemetry"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/theme"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/v512"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/vault"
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
	peers := e.Peers()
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
		pass := c.Secret("Postgres Password (optional, kept inside the locked vault)")
		if pass != "" && !e.DryRun {
			if err := e.SetPGPassword("127.0.0.1", p.LocalPort, p.DBName, p.DBUser, pass); err != nil {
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
	_ = e.SaveSettings()

	// Switching hosts: end the old tunnel first (bash left it running).
	if e.Tunnel.Sock != "" && !e.DryRun {
		e.CloseTunnel()
	}
	opts := sshx.Options{KnownHosts: e.P.KnownHosts, KeyPath: e.P.RunSSHKey, Port: p.SSHPort}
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
	if err := e.AddPeer(p); err != nil {
		c.Warn("! Could not save the host profile: %v", err)
	}
	e.Security("TUNNEL", fmt.Sprintf("Connected encrypted tunnel to %s (%s:%s) on 127.0.0.1:%s", p.Label, p.Target, p.SSHPort, p.LocalPort))
	c.OK("✓ Encrypted Tunnel Active: %s (%s:%s)", p.Label, p.Target, p.SSHPort)
	c.OK("✓ Postgres Loopback Bridge: 127.0.0.1:%s -> %s@%s", p.LocalPort, p.DBUser, p.DBName)
	if (catalog.DB{URI: e.ActivePGURI()}).Ping(bg()) {
		c.OK("✓ Postgres Database Verified ONLINE!")
	} else {
		c.Warn("! Tunnel is up, but Postgres did not respond yet (check the remote DB and its password).")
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
	c.Line("%sYour Client Ed25519 Public Key (kept in the vault):%s", c.T.Accent, theme.Reset)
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
	cmd := sshx.PushKeyCommand(e.P.KnownHosts, e.P.RunSSHPub, pub, port, target)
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

// askSealPass asks for a .v512 sealing passphrase twice. ok is false when
// the person gives up or the two don't match.
func askSealPass(c *Console) ([]byte, bool) {
	for i := 0; i < 3; i++ {
		p1 := c.Secret(fmt.Sprintf("Sealing passphrase (at least %d characters)", v512.MinSealPass))
		if p1 == "" {
			return nil, false
		}
		if len(p1) < v512.MinSealPass {
			c.Err("✗ Too short. Use at least %d characters.", v512.MinSealPass)
			continue
		}
		if p2 := c.Secret("Type it again"); p2 != p1 {
			c.Err("✗ The two didn't match. Try again.")
			continue
		}
		return []byte(p1), true
	}
	return nil, false
}

// openV512 opens a .v512 file of either kind into out: old bash files with
// the keys moved in by Migrate my vault, new ones with their passphrase.
func (m *Model) openV512(c *Console, in, out string) bool {
	e := m.env
	switch v512.Format(in) {
	case 1:
		if !e.HasLegacyKeys() {
			c.Err("✗ This is an old bash-version .v512 file, and this device has no old keys.")
			c.Mute("Open it on the device that made it, or run Migrate my vault there first.")
			return false
		}
		if err := v512.OpenAny(in, out, nil, e.LegacyKeys()); err != nil {
			c.Err("✗ Could not open it: %v", err)
			return false
		}
		return true
	case 2:
		for i := 0; i < 3; i++ {
			pw := c.Secret("Passphrase for " + filepath.Base(in))
			if pw == "" {
				return false
			}
			c.Mute("Checking…")
			err := v512.Open(in, out, []byte(pw))
			if err == nil {
				return true
			}
			if !errors.Is(err, v512.ErrWrongPass) {
				c.Err("✗ Could not open it: %v", err)
				return false
			}
			c.Err("✗ Wrong passphrase, or the file was changed.")
		}
		return false
	}
	c.Err("✗ That is not a .v512 file.")
	return false
}

// v512Files replaces the bash Pair Vault 512 screen. Files are now sealed
// with a passphrase chosen at sealing time, so there is no key to pair.
func (m *Model) v512Files(c *Console) {
	e := m.env
	heading(c, c.T.Primary, "◈ .V512 SEALED FILES (SEAL / OPEN / RE-SEAL OLD)", false)
	c.Mute("Each .v512 file is sealed with its own passphrase. There is no key to pair.\n")
	c.Hint("s seals a file. Give the passphrase to the other person some",
		"other way than the file itself (say it, or a different app).",
		"o opens a .v512 file. r turns old bash-version .v512 files into",
		"new ones, so they no longer need the old keys.", "")
	c.Line("[s] Seal a file with a passphrase")
	c.Line("[o] Open a .v512 file")
	c.Line("[r] Re-seal old bash-version .v512 files")
	c.Line("[q] Back")
	ch := c.Key()
	c.Out("\n")
	switch ch {
	case "s", "S":
		in := strings.TrimSpace(c.Prompt("File to seal", ""))
		fi, err := os.Stat(in)
		if in == "" || err != nil || !fi.Mode().IsRegular() {
			c.Err("✗ That file doesn't exist.")
			return
		}
		out := in + ".v512"
		if _, err := os.Stat(out); err == nil {
			c.Err("✗ %s already exists.", out)
			return
		}
		pw, ok := askSealPass(c)
		if !ok {
			return
		}
		if e.DryRun {
			dryRun(c, "Would seal %s -> %s", in, out)
			return
		}
		c.Mute("Sealing…")
		if err := v512.Seal(in, out, pw); err != nil {
			c.Err("✗ Sealing failed: %v", err)
			return
		}
		e.Security("SEAL", "Sealed "+filepath.Base(out))
		c.OK("✓ Sealed -> %s", out)
		c.Hint("", "The original file is still there. Delete it yourself if you",
			"only want the sealed copy.")
	case "o", "O":
		in := strings.TrimSpace(c.Prompt("The .v512 file to open", ""))
		if _, err := os.Stat(in); in == "" || err != nil {
			c.Err("✗ That file doesn't exist.")
			return
		}
		out := strings.TrimSuffix(in, ".v512")
		if out == in {
			out = in + ".opened"
		}
		if _, err := os.Stat(out); err == nil {
			out = strings.TrimSpace(c.Prompt(filepath.Base(out)+" exists. Save the opened file as", out+".opened"))
			if _, err := os.Stat(out); out == "" || err == nil {
				c.Err("✗ Not overwriting an existing file.")
				return
			}
		}
		if e.DryRun {
			dryRun(c, "Would open %s -> %s", in, out)
			return
		}
		if m.openV512(c, in, out) {
			c.OK("✓ Opened -> %s", out)
		}
	case "r", "R":
		m.resealOld(c)
	}
}

// resealOld turns bash-version .v512 files into new ones (security item 7).
func (m *Model) resealOld(c *Console) {
	e := m.env
	heading(c, c.T.Primary, "◈ RE-SEAL OLD .V512 FILES", false)
	c.Hint("Old .v512 files from the bash version open only with the old",
		"keys that Migrate my vault kept in your vault. This re-seals them",
		"with a passphrase you choose now. Give a file or a folder.", "")
	if !e.HasLegacyKeys() {
		c.Warn("This device has no old keys, so there is nothing it can re-seal.")
		return
	}
	root := strings.TrimSpace(c.Prompt("File or folder", e.P.Downloads))
	var files []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type().IsRegular() && strings.HasSuffix(p, ".v512") && v512.Format(p) == 1 {
			files = append(files, p)
		}
		return nil
	})
	if len(files) == 0 {
		c.Line("No old .v512 files found there.")
		return
	}
	c.Line("\n%sOld files found:%s", c.T.Accent, theme.Reset)
	for _, f := range files {
		c.Line("  %s", f)
	}
	pw, ok := askSealPass(c)
	if !ok {
		return
	}
	if e.DryRun {
		dryRun(c, "Would re-seal %d file(s)", len(files))
		return
	}
	var kept []string
	done := 0
	for _, f := range files {
		k, err := v512.Reseal(f, e.LegacyKeys(), pw)
		if err != nil {
			c.Err("✗ %s: %v", filepath.Base(f), err)
			continue
		}
		kept = append(kept, k)
		done++
		c.OK("✓ Re-sealed %s", f)
	}
	e.Security("RESEAL", fmt.Sprintf("Re-sealed %d old .v512 file(s)", done))
	if len(kept) == 0 {
		return
	}
	c.Hint("", "Each old copy was kept with an .old ending, in case.")
	if a := c.Prompt("Delete those old copies now? (y/n)", "n"); a == "y" || a == "Y" {
		for _, k := range kept {
			_ = os.Remove(k)
		}
		c.OK("✓ Deleted %d old copies.", len(kept))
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
		return m.wizard(m.v512Files)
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
		"Saying y makes a .v512 copy sealed with a passphrase you choose.",
		"Give that passphrase to whoever downloads it, some other way.",
		"Type a full path, e.g. "+home+"/Music/song.mp3")
	if uri == "" {
		uri = strings.TrimSpace(c.Prompt("Postgres URI", "postgresql://"+e.S.PGUser+"@127.0.0.1:5432/"+e.S.PGName))
		e.S.PGURL = config.Clean(uri)
		uri = e.S.PGURL
		if !e.DryRun {
			_ = e.SaveSettings()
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
	seal := c.Prompt("Seal as .v512 with a passphrase? (y/n)", "y")
	final, enc := fpath, false
	var pw []byte
	if seal == "y" || seal == "Y" {
		var ok bool
		if pw, ok = askSealPass(c); !ok {
			c.Warn("! Not sealed. Hosting the plain file instead.")
			seal = "n"
		}
	}
	if seal == "y" || seal == "Y" {
		if fi.IsDir() {
			tarPath := strings.TrimRight(fpath, "/") + ".tar.gz"
			if e.DryRun {
				final, enc = tarPath+".v512", true
			} else if err := tarDir(fpath, tarPath); err != nil {
				c.Err("✗ Could not pack the folder: %v", err)
			} else {
				if err := v512.Seal(tarPath, tarPath+".v512", pw); err == nil {
					final, enc = tarPath+".v512", true
				} else {
					c.Err("✗ Encryption failed: %v", err)
				}
				_ = os.Remove(tarPath)
			}
		} else if fi.Mode().IsRegular() {
			if e.DryRun {
				final, enc = fpath+".v512", true
			} else if err := v512.Seal(fpath, fpath+".v512", pw); err == nil {
				final, enc = fpath+".v512", true
			} else {
				c.Err("✗ Encryption failed: %v", err)
			}
		}
	}
	name := filepath.Base(final)
	// key_epoch 2 marks the passphrase-sealed .v512 format in the catalog.
	ep := 0
	if enc {
		ep = 2
	}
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
		"For a .v512 file you'll be asked for its passphrase.")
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
	if !m.openV512(c, dest, out) {
		c.Warn("! The sealed file is still saved at %s.", dest)
		return
	}
	c.OK("✓ Opened -> %s", out)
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
		return m.wizard(m.v512Files)
	case 6:
		return m.wizard(m.resealOld)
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
	peers := e.Peers()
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
		if ok, err := e.RemovePeer(n); err != nil {
			c.Err("✗ %v", err)
		} else if ok {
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
		fp, err := e.ResignSSH()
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
		e.Report(actor, desc)
		e.Security("REPORT", "Incident filed against "+actor+": "+desc)
		c.OK("✓ Incident report recorded to %s", e.P.ReportLog)
	case "l", "L":
		c.Line("\n%sSecurity Log:%s", c.T.Accent, theme.Reset)
		for _, l := range e.Log.Tail(15) {
			c.Line("%s", l)
		}
		c.Line("\n%sIncident Reports:%s", c.T.Accent, theme.Reset)
		for _, l := range e.Reports.Tail(10) {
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
		_ = e.SaveSettings()
		m.setStatus("✓ Theme switched to " + s.Theme + ".")
	case 1:
		if s.FontStyle == "nerd" {
			s.FontStyle = "ascii"
		} else {
			s.FontStyle = "nerd"
		}
		_ = e.SaveSettings()
		m.setStatus("✓ Glyph mode set to " + s.FontStyle + ".")
	case 2:
		return m.run(false, func(c *Console) {
			s.Username = nonEmpty(config.Clean(c.Prompt("New Username", s.Username)), s.Username)
			s.Device = nonEmpty(config.Clean(c.Prompt("New Device Name", s.Device)), s.Device)
			_ = e.SaveSettings()
			m.setStatus("✓ Operator identity updated.")
		})
	case 3:
		return m.run(false, func(c *Console) {
			s.Bio = config.Clean(c.Prompt("Operator Bio", s.Bio))
			s.Avatar = config.Clean(c.Prompt("Avatar Badge or Image Path", s.Avatar))
			_ = e.SaveSettings()
			m.setStatus("✓ Profile updated.")
		})
	case 4:
		return m.run(false, func(c *Console) { m.changePassphrase(c) })
	case 5:
		s.RequireApproval = !s.RequireApproval
		_ = e.SaveSettings()
		m.setStatus("✓ Remote Control Approval Gate toggled.")
	case 6:
		return m.run(false, func(c *Console) {
			s.PGUser = nonEmpty(config.Clean(c.Prompt("Postgres DB Role/User", s.PGUser)), s.PGUser)
			s.PGName = nonEmpty(config.Clean(c.Prompt("Postgres DB Name", s.PGName)), s.PGName)
			if pass := c.Secret("Postgres Password for 127.0.0.1 (blank to skip)"); pass != "" && !e.DryRun {
				_ = e.SetPGPassword("127.0.0.1", "*", s.PGName, s.PGUser, pass)
			}
			_ = e.SaveSettings()
			m.setStatus("✓ Tunnel DB target set to " + s.PGUser + "@" + s.PGName + ".")
		})
	case 7:
		return m.run(false, func(c *Console) {
			def := s.PGURL
			if def == "" {
				def = "postgresql://" + s.PGUser + "@127.0.0.1:5432/" + s.PGName
			}
			s.PGURL = config.Clean(c.Prompt("Default Local Postgres URI", def))
			_ = e.SaveSettings()
			m.setStatus("✓ Postgres URI saved.")
		})
	case 8:
		return m.run(false, func(c *Console) {
			cur := "never"
			if s.IdleLockMinutes > 0 {
				cur = strconv.Itoa(s.IdleLockMinutes)
			}
			v := strings.TrimSpace(c.Prompt("Lock after how many idle minutes? (1-1440, or never)", cur))
			switch n, err := strconv.Atoi(v); {
			case strings.EqualFold(v, "never") || v == "0":
				s.IdleLockMinutes = -1
			case err == nil && n >= 1 && n <= 1440:
				s.IdleLockMinutes = n
			default:
				m.setStatus("✗ Not changed: use a number from 1 to 1440, or never.")
				return
			}
			_ = e.SaveSettings()
			m.setStatus("✓ Idle lock set to " + idleText(s.IdleLockMinutes) + ".")
		})
	case 9:
		if e.Door.Active() {
			m.status = statusLine{style: theme.Warn, text: "Close the open door session first."}
			return nil
		}
		return m.run(false, func(c *Console) { m.doorSettings(c) })
	}
	return nil
}

// doorSettings asks for the door session numbers. Each one keeps its value
// when the answer is blank or out of range.
func (m *Model) doorSettings(c *Console) {
	e := m.env
	s := &e.S
	c.Hint("", "Enter keeps each value. These apply to the next session.")
	num := func(label string, cur, lo, hi int) int {
		v := strings.TrimSpace(c.Prompt(fmt.Sprintf("%s (%d-%d)", label, lo, hi), strconv.Itoa(cur)))
		if n, err := strconv.Atoi(v); err == nil && n >= lo && n <= hi {
			return n
		}
		if v != strconv.Itoa(cur) {
			c.Warn("! Kept %d: use a number from %d to %d.", cur, lo, hi)
		}
		return cur
	}
	s.GatePort = num("Gate UDP port when hosting", e.GatePort(), 1024, 65535)
	s.CodeMinutes = num("Minutes a one-time code works", s.CodeMinutes, 1, 15)
	s.RekeyMinMiB = num("New keys after at least this many MiB", s.RekeyMinMiB, 1, 1024)
	s.RekeyMaxMiB = num("and at most this many MiB", s.RekeyMaxMiB, s.RekeyMinMiB, 1024)
	s.SSHDPort = num("This device's own sshd port", s.SSHDPort, 1, 65535)
	c.Hint("", "Remote control (Door 3):")
	s.RCRekeySeconds = num("New keys every this many seconds when hosting", s.RCRekeySeconds, 15, 600)
	s.RCIdleMinutes = num("Control of this device ends after this many idle minutes", s.RCIdleMinutes, 1, 1440)
	s.RCMaxMinutes = num("and after this many minutes in total", s.RCMaxMinutes, 1, 1440)
	_ = e.SaveSettings()
	m.setStatus(fmt.Sprintf("✓ Door: UDP %d, codes %d min, new keys every %d-%d MiB, or %d s when controlling.",
		s.GatePort, s.CodeMinutes, s.RekeyMinMiB, s.RekeyMaxMiB, s.RCRekeySeconds))
}

func idleText(n int) string {
	if n <= 0 {
		return "never"
	}
	return strconv.Itoa(n) + " min"
}

// changePassphrase is Settings item 5: a new Door 1 passphrase.
func (m *Model) changePassphrase(c *Console) {
	e := m.env
	heading(c, c.T.Primary, "◈ CHANGE DOOR 1 PASSPHRASE", false)
	c.Hint("This is the passphrase that opens ssh-vault on this device.",
		"There is no way to recover it, so pick one you will remember.")
	old := c.Secret("Current passphrase")
	if old == "" {
		return
	}
	n1 := c.Secret(fmt.Sprintf("New passphrase (at least %d characters)", vault.MinPassphrase))
	if len(n1) < vault.MinPassphrase {
		m.setStatus("✗ Not changed: the new passphrase is too short.")
		return
	}
	if c.Secret("Type the new one again") != n1 {
		m.setStatus("✗ Not changed: the two new passphrases didn't match.")
		return
	}
	if e.DryRun {
		m.setStatus("[DRY-RUN] The passphrase was not changed.")
		return
	}
	c.Mute("Checking…")
	if err := e.ChangePassphrase([]byte(old), []byte(n1)); err != nil {
		if errors.Is(err, vault.ErrWrongPassphrase) {
			m.setStatus("✗ Not changed: the current passphrase was wrong.")
		} else {
			m.setStatus("✗ Not changed: " + err.Error())
		}
		return
	}
	m.setStatus("✓ Door 1 passphrase changed.")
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
	// Every write goes through an os.Root, so no chain of links in the
	// archive can lead a later entry out of the folder.
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	rt, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer rt.Close()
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
		rel, err := filepath.Rel(root, target)
		if err != nil {
			return err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := rt.MkdirAll(rel, 0o700); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := rt.MkdirAll(filepath.Dir(rel), 0o700); err != nil {
				return err
			}
			if fi, err := rt.Lstat(rel); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("archive entry %q would write through a link", hdr.Name)
			}
			out, err := rt.OpenFile(rel, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, os.FileMode(hdr.Mode)&0o755|0o600)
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
			if err := rt.MkdirAll(filepath.Dir(rel), 0o700); err != nil {
				return err
			}
			_ = rt.Remove(rel)
			if err := rt.Symlink(hdr.Linkname, rel); err != nil {
				return err
			}
		}
	}
}
