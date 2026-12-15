package tui

import (
	"strings"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/theme"
)

// helpPage is one screen of a help topic: a heading and short lines.
// Lines that start with "# " are printed as small headings.
type helpPage struct {
	title string
	lines []string
}

// showHelp shows the plain-language guide for a screen, opened with ?.
// Each topic is a few short pages so it fits on a phone screen: Enter
// shows the next page and q closes the guide.
func showHelp(c *Console, topic, downloads string) {
	pages := helpTopic(topic, downloads)
	for i, pg := range pages {
		if i > 0 {
			c.Clear()
		}
		c.Line("%s%s%s%s", c.T.Primary, theme.Bold, pg.title, theme.Reset)
		if len(pages) > 1 {
			c.Mute("  page %d of %d", i+1, len(pages))
		}
		c.Line("")
		for _, l := range pg.lines {
			if strings.HasPrefix(l, "# ") {
				c.Line("%s%s%s", c.T.Accent, strings.TrimPrefix(l, "# "), theme.Reset)
				continue
			}
			c.Line("%s", l)
		}
		if i == len(pages)-1 {
			return // the wizard's own "Press Enter to go back" follows
		}
		c.Out("\n " + theme.Muted + "Enter: next page   q: close the guide" + theme.Reset)
		switch c.Key() {
		case "q", "Q", "b", "B", "ESC", "":
			c.Line("")
			return
		}
	}
}

// helpTopic returns the pages for one topic. Every key named here is a
// real key on that screen; keep them in step with menu.go and session.go.
// Lines stay under 60 columns so a page fits a phone in portrait.
func helpTopic(topic, downloads string) []helpPage {
	switch topic {
	case "main":
		return []helpPage{
			{"◈ SSH-VAULT: WHAT IS THIS?", []string{
				"ssh-vault moves files between your devices and lets",
				"you help someone on their device, privately.",
				"Everything it sends is scrambled (encrypted), so",
				"nobody in between can read it.",
				"",
				"# The home screen has four choices:",
				"  1 Send or receive files  share files with a device",
				"                           on the same Wi-Fi",
				"  2 Lock or unlock a file  put a passphrase on a file",
				"  3 Remote Control         help, or get help, on",
				"                           another device",
				"  4 Settings               your computers, safety",
				"                           checks, colors, passphrase",
				"",
				"Press a number, or use the arrows and Enter.",
			}},
			{"◈ GETTING AROUND", []string{
				"  1-4 or Enter   open a choice",
				"  arrow keys     move between choices",
				"  b or Esc       go back one step",
				"  ?              help for the screen you're on",
				"  q              lock ssh-vault and quit",
				"",
				"# Your passphrase",
				"ssh-vault asks for your passphrase each time it opens.",
				"It locks itself after 15 minutes of no use (change",
				"that in Settings › Passphrase & auto-lock). Locking",
				"also ends any session that is open.",
				"",
				"# Old letter keys still work on the home screen:",
				"  k lock a file   c connect   p set up a computer",
				"  d the session screen",
			}},
			{"◈ WHERE TO START", []string{
				"# Share a file with a phone or laptop nearby",
				"  Both devices open ssh-vault and press 1.",
				"  One presses o (start), then a (make a code).",
				"  The other presses j (join) and types the address",
				"  and code. Both check the words match, then send.",
				"",
				"# Send a file by email or chat, safely",
				"  Press 2, then Lock a file. Send the file any way.",
				"  Tell the person the passphrase a different way,",
				"  for example in a phone call.",
				"",
				"# Log in to your own computer (for experienced users)",
				"  Settings › My computers.",
			}},
		}
	case "lock":
		return []helpPage{
			{"◈ HELP: LOCK OR UNLOCK A FILE", []string{
				"This puts a passphrase (a long password) on one",
				"file. The locked copy ends in .v512 and can't be",
				"read without that passphrase.",
				"",
				"# Lock a file (s)",
				"  Type where the file is and choose a passphrase.",
				"  A locked copy ending in .v512 is saved next to",
				"  it. The original stays as it was.",
				"",
				"# Unlock a file (o)",
				"  Type where the .v512 file is and its passphrase.",
				"  The original is saved next to it.",
				"",
				"# Update old locked files (r)",
				"  Only for .v512 files made by the old bash version",
				"  of ssh-vault. It locks them again the new way.",
			}},
			{"◈ WHY IT WORKS THIS WAY", []string{
				"A locked file is safe to send by email, chat or USB,",
				"because the file alone is useless.",
				"",
				"Never send the passphrase together with the file. If",
				"someone gets both, they can open it. Say it in a",
				"call, or send it through a different app.",
				"",
				"If the file is changed even a little on the way,",
				"unlocking fails instead of giving you a damaged",
				"file. That is on purpose.",
				"",
				"If you forget the passphrase, nobody can open the",
				"file, not even ssh-vault.",
			}},
		}
	case "session":
		return []helpPage{
			{"◈ HELP: SEND OR RECEIVE FILES", []string{
				"A session joins two or more devices on the same",
				"Wi-Fi or network. One device starts it (the host),",
				"others join it (guests). It lasts until it's closed,",
				"and nothing about it is kept afterwards.",
				"",
				"# On the device that starts it (host)",
				"  o  start. The screen shows the address others need.",
				"  a  make a one-time code for one person. Give it to",
				"     them another way, for example in a message. It",
				"     works once, for a few minutes.",
				"  s  send a file or folder    d  remove a person",
				"  x  end the session for everyone",
			}},
			{"◈ JOINING AND CHECKING", []string{
				"# On the device that joins (guest)",
				"  j  join: type the host's address and paste the code",
				"  s  send a file or folder to the host",
				"  l  private link to another guest (next page)",
				"  x  leave the session",
				"",
				"# Check words",
				"When someone joins, both screens show three words.",
				"Press y only if both screens show the same three.",
				"If they differ, press n: someone may be listening in.",
				"",
				"# Every file is asked about on both devices",
				"  y allows it, n refuses. No answer counts as no.",
				"  Files you get land in: " + downloads,
			}},
			{"◈ PRIVATE LINK BETWEEN GUESTS", []string{
				"Two guests can send to each other through the host,",
				"sealed so the host can't read it. The host is asked",
				"whether to carry it and sees only how much passes.",
				"",
				"Both guests see five safety words. Compare them by",
				"voice or another app, not through the host, and",
				"press y only if all five match. u closes a link.",
				"",
				"# For experienced users (guest only)",
				"  h  the host's command line   g  its database",
				"  p  set up an SSH login on the host",
				"",
				"A session ends if a device changes network or",
				"ssh-vault locks. Remote control: home item 3.",
			}},
		}
	case "remote":
		return []helpPage{
			{"◈ HELP: REMOTE CONTROL", []string{
				"Remote control lets one person use another device's",
				"command line, to fix or set something up for them.",
				"Both devices must be on the same Wi-Fi or network.",
				"",
				"# Get help on this device (you are helped)",
				"  Choose it, then type the address and code the",
				"  helper gives you. You are asked on this screen",
				"  whether they may control this device. Nothing",
				"  runs until you say yes.",
				"",
				"# Help someone else (you help)",
				"  Choose it, press a to make a code, and give it to",
				"  them another way, for example by phone.",
			}},
			{"◈ WHAT THE HELPER CAN DO", []string{
				"Once the other person says yes, the helper has:",
				"  h  their command line. Type exit, or press Ctrl-]",
				"     to come back.",
				"  t  a command line that keeps running if you leave",
				"  c  run one command and see what it printed",
				"  d  remove them    x  end the session",
				"",
				"Only the device that joins can be controlled.",
				"Nobody can take control of the device that started",
				"the session.",
			}},
			{"◈ STAYING SAFE", []string{
				"On the device being helped:",
				"  • A red bar shows on every screen.",
				"  • Everything the helper runs goes in its log",
				"    (Settings › Safety & activity › Activity log).",
				"  • Press ! at any time to stop it at once.",
				"",
				"It also stops by itself after 15 minutes with no",
				"activity, and after 8 hours in total. Change these",
				"in Remote Control › Time limits & settings.",
				"",
				"The keys that protect it change every minute.",
			}},
		}
	case "computers":
		return []helpPage{
			{"◈ HELP: MY COMPUTERS", []string{
				"This is for logging in to a computer you own, like",
				"a home server, with SSH (the standard way to log in",
				"to another computer over a network).",
				"",
				"# First time, in this order",
				"  1 Set up a computer: sends this device's login key.",
				"    It asks for the computer's normal password once.",
				"    If it asks 'Are you sure you want to continue",
				"    connecting', type yes.",
				"  2 Connect: type user@computer, then press Enter on",
				"    each question to keep the suggested answer.",
				"  3 Disconnect when you're done.",
			}},
			{"◈ MORE IN MY COMPUTERS", []string{
				"  Command line ›  the computer's command line, one",
				"                  that keeps running (tmux), or one",
				"                  command",
				"  Files ›         download from its file list, play",
				"                  music or video from it (needs mpv,",
				"                  ffplay or vlc here), or share a",
				"                  file (run that ON the computer)",
				"  Permission ›    a computer can make others ask first",
				"  Saved computers & keys   where you've connected",
				"  Database login ›         the database (Postgres)",
				"                           login that Connect uses",
				"",
				"Downloads land in: " + downloads,
			}},
		}
	case "safety":
		return []helpPage{
			{"◈ HELP: SAFETY & ACTIVITY", []string{
				"Look here to check things, or if something seems wrong.",
				"",
				"  Cut every connection now  stops all links at once",
				"  Check this device ›       what's connected, network",
				"                            speed, device and",
				"                            database health",
				"  Activity log              what ssh-vault has done",
				"  Write an incident note    a note kept in your vault",
				"  Block an address          refuse one IP address (a",
				"                            device's number on a network)",
				"  Make a new login key      replaces this device's SSH",
				"                            key; set up your computers",
				"                            again afterwards",
			}},
			{"◈ WARNINGS", []string{
				"Warnings above 0 at the top of the screen usually",
				"mean the database is open to the whole network, or",
				"many half-open connections were seen.",
				"",
				"Check this device › What's connected now shows what",
				"is listening, so you can close what you don't need.",
				"",
				"If you think someone got in: Cut every connection",
				"now, then Make a new login key.",
			}},
		}
	case "settings":
		return []helpPage{
			{"◈ HELP: SETTINGS", []string{
				"Changes are saved as you make them. b goes back.",
				"",
				"  My computers ›            log in to your own",
				"                            computers with SSH",
				"  Safety & activity ›       checks, log, blocking",
				"  Look ›                    colors; choose plain",
				"                            symbols if boxes look broken",
				"  About you ›               your name, device name, bio",
				"  Passphrase & auto-lock ›  the passphrase that opens",
				"                            ssh-vault, and how long",
				"                            before it locks itself",
				"  Sessions & remote control the session port, how long",
				"                            codes last, time limits",
			}},
			{"◈ ABOUT THE PASSPHRASE", []string{
				"Your passphrase protects everything ssh-vault keeps",
				"on this device. Choose a long one you can remember,",
				"like four or five random words.",
				"",
				"If you forget it, ssh-vault can't open its saved",
				"settings and keys. There is no reset.",
				"",
				"After several wrong tries it makes you wait, and",
				"then locks for 15 minutes.",
			}},
		}
	}
	return []helpPage{{"◈ HELP", []string{"No help for this screen yet."}}}
}
