package tui

import "github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/theme"

// showHelp is the bash show_help: a plain-language page for each screen,
// opened with the ? key.
func showHelp(c *Console, topic, downloads string) {
	head := func(t string) { c.Line("%s%s%s%s\n", c.T.Primary, theme.Bold, t, theme.Reset) }
	acc := func(t string) { c.Line("%s%s%s", c.T.Accent, t, theme.Reset) }
	p := func(lines ...string) {
		for _, l := range lines {
			c.Line("%s", l)
		}
	}
	switch topic {
	case "main":
		head("◈ SSH-VAULT HELP: WHAT AM I LOOKING AT?")
		p("  Host   = the other machine you connect to (files, database)",
			"  Client = this device, the one you are using right now",
			"")
		acc("First time, in this order:")
		p("  1. p  Send your key to the host. It asks for the host's",
			"        login password once. After that, no password.",
			"  2. c  Connect: type user@host, press Enter on each question",
			"        to keep the [default]. Top bar then shows DB: ONLINE.",
			"  3. k  Only for .v512 files: s seals a file with a passphrase",
			"        you choose, o opens one. Tell the other person the",
			"        passphrase some other way than the file itself.",
			"")
		acc("The four boxes (arrow keys + Enter, or press 1-4):")
		p("  1 Data Transfer   connect, share files, download, stream",
			"  2 Remote Control  use the host's command line from here",
			"  3 Security Desk   ports, logs, new keys, block an IP",
			"  4 Settings        colors, names, passphrase, idle lock",
			"  d Doors           send files to a device on this network",
			"                    through the three-hole door",
			"  q locks ssh-vault and quits. It also locks by itself after",
			"  15 idle minutes (change that in Settings). Press ? on any",
			"  desk for help.")
	case "data":
		head("◈ HELP: DATA TRANSFER & HOSTING DESK")
		c.Hint("This desk links you to the host and moves files.")
		p("",
			"  Connect          link to the host (same as c)",
			"  Push Key         one-time setup per host (same as p)",
			"  .v512 Files      seal a file with a passphrase you choose,",
			"                   or open one (same as k)",
			"  Host & Publish   run this ON THE HOST. It adds a file",
			"                   that lives on that machine to the list",
			"                   other devices can download from.",
			"  Browse Catalog   see the host's list, type an ID number",
			"                   to download. Files land in:",
			"                   "+downloads,
			"  Stream Media     play audio/video from the host",
			"                   (needs mpv, ffplay or vlc here)",
			"  Close Tunnel     disconnect from the host")
	case "remote":
		head("◈ HELP: REMOTE CONTROL DESK")
		c.Hint("This desk lets you type commands on the host from here.")
		p("",
			"  Remote Shell     the host's command line. Type exit to",
			"                   come back.",
			"  tmux Session     a command line that keeps running if you",
			"                   disconnect. Leave it with Ctrl-b then d.",
			"  Request / Approval Gate",
			"                   only matters if the host turned on the",
			"                   approval gate in Settings. The client",
			"                   asks, the host approves, then it works.",
			"  Single Command   run one command on the host, see output",
			"  Emergency Revoke cut every connection right now",
			"",
			"  Approval Gate DIRECT (top bar) means no asking is needed.")
	case "security":
		head("◈ HELP: SECURITY DESK")
		c.Hint("Look here to check things, or when something looks wrong.")
		p("",
			"  Port Inspector   what is listening; close tunnels",
			"  Saved Hosts      hosts you've connected to and your key",
			"  Traffic Gauge    live network speed (press q to stop)",
			"  Postgres Health  is the host's database answering?",
			"  Device Telemetry CPU, memory and uptime of a machine",
			"  .v512 Files      seal or open a .v512 file (see desk 1)",
			"  Re-seal Old      turns .v512 files from the bash version",
			"                   into passphrase-sealed ones",
			"  Re-sign / Ban    new SSH key, block an IP, report, logs",
			"",
			"  Alerts above 0 usually mean Postgres is open to the whole",
			"  network or many half-open connections were seen.")
	case "settings":
		head("◈ HELP: SETTINGS & PROFILE")
		c.Hint("Changes save as you make them. b goes back.")
		p("",
			"  Theme / Glyphs   colors; use ASCII if boxes look broken",
			"  Username/Device  the name shown on screen and on new keys",
			"  Bio / Avatar     the text and badge at the top",
			"  Passphrase       change the one that opens ssh-vault",
			"  Approval Gate    host only: clients must ask first",
			"  Tunnel Postgres  database user, name and password that c",
			"                   uses on the host",
			"  Default URI      database used when no host is connected",
			"  Idle Lock        minutes before ssh-vault locks itself",
			"  Door Sessions    gate port, how long codes work, how",
			"                   often keys change, this device's sshd")
	case "session":
		head("◈ HELP: DOORS (SESSIONS ON THIS NETWORK)")
		c.Hint("A session links two devices on the same network through",
			"the three-hole door. It ends when it is closed, and its keys",
			"are wiped. Nothing about it is kept.")
		p("")
		acc("On the host (the device with the files and Postgres):")
		p("  o  open a file transfer session. The screen shows the",
			"     address and gate port others need.",
			"  a  make a one-time code for one client. Send the code",
			"     another way, for example in a message.",
			"     When the client pairs, you see three check words.",
			"     Press y only if the client's screen shows the same.",
			"  s  send a file or folder to a client",
			"  d  drop a client, x close the session for everyone",
			"  When one client asks for a sealed link to another, you're",
			"  asked whether to carry it. You can't read what passes;",
			"  you see only how much. Dropping either client ends it.")
		acc("On a client:")
		p("  j  join: type the host's address:port and paste the code",
			"  s  send a file or folder to the host, or to another",
			"     client over a sealed link",
			"  l  open a sealed link to another client in the session.",
			"     You both see five safety words. Compare them by voice",
			"     or another app, not through the host, and press y",
			"     only if all five match. No file moves until both of",
			"     you did. u closes a link.",
			"  h  the host's command line, g its Postgres, p push your",
			"     key. These use OpenSSH, inside the door.",
			"  x  leave the session")
		acc("Every transfer is asked about on both devices:")
		p("  y allows it, n refuses. No answer counts as no.",
			"  Received files land in: "+downloads)
		acc("Remote control (Door 3):")
		p("  r  on the host: open a remote control session and make",
			"     a code (a) for the client to control. Nobody can",
			"     control a host.",
			"  The client is asked on its own screen whether the host",
			"  may control it. Nothing runs there until it says yes.",
			"  Then the host has h a shell, t a tmux session (it keeps",
			"  running when you leave) and c one command. Ctrl-] comes",
			"  back from a shell. Keys change every minute.",
			"  On the controlled client a red bar shows on every screen,",
			"  every shell and command goes in its security log, and",
			"  ! ends it at once. It also ends after the idle and total",
			"  limits in Settings (15 minutes idle, 8 hours by default).")
	}
}
