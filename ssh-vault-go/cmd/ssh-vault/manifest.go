package main

// manageScriptsLines are the lines manage-scripts reads from every tool it
// lists: CUSTOM_SCRIPT marks the file as one of its tools, and the DESC and
// ARGS lines give its summary and the arguments its menu offers. The store
// installs this program itself as ssh-vault, with no script around it, so
// the lines live inside the program, each on a line of its own. They are
// printed by the hidden --manifest option, which also keeps the linker from
// dropping them.
var manageScriptsLines = "\n" +
	"# CUSTOM_SCRIPT\n" +
	"# DESC: Secure SSH + Postgres dashboard: passphrase lock, three-hole Door sessions, file transfers, remote control and Vault 512.\n" +
	"# ARGS: --dry-run --status\n"
