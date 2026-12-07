// Command latch is the Latchkey server and its command-line interface.
//
// The CLI covers everything the REST API can do, so the console is a
// convenience, never a requirement.
package main

import (
	"fmt"
	"os"
)

const usage = `latch — Latchkey identity provider

Everyday (talks to a server; run "latch login" first):
  latch grant WHO APP ROLE...      give access   (WHO: username, group:SLUG, sa:SLUG)
                                   -zone lan -for 7d -mfa -deny -dry-run
  latch explain WHO APP            why WHO can or cannot use APP (-ip, -action)
  latch users     list | get | add | set | set-password | avatar | credentials | remove-credential
                  | disable | lock | enable | delete
  latch groups    list | members | add | set | delete | add-member | remove-member
  latch apps      list | get | add | hosts | role | rules | oidc | delete
  latch zones     list | add | set
  latch grants    list | delete
  latch policies  list | get | apply -f FILE [-dry-run] | delete
  latch keys      list | create | revoke
  latch sa        list | add | disable | enable | delete     (service accounts)
  latch access    matrix [-users]                        who can use which app
  latch audit     [-n 30] [-action A] [-actor WHO]
  latch login -server URL           save server + API key (~/.config/latchkey/cli.json, 0600)
  latch whoami

Server and maintenance (run where the server runs):
  latch serve                      run the server (config: -config FILE, LATCH_* env)
  latch health                     exit 0 if the local server is ready (healthcheck)
  latch migrate [up|status]        database migrations
  latch admin create-owner -username NAME   first owner + API key
  latch explain -db DSN | -f FILE ...       explain against a database or a policy file
  latch version

Add --json to any command for machine-readable output. "latch CMD -h" shows flags.
`

func main() {
	args := stripGlobalFlags(os.Args[1:])
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmds := map[string]func([]string) error{
		"serve": cmdServe, "health": cmdHealth, "migrate": cmdMigrate, "admin": cmdAdmin,
		"explain": cmdExplain, "version": func([]string) error { return cmdVersion() },
		"login": cmdLogin, "whoami": cmdWhoami,
		"users": cmdUsers, "user": cmdUsers, "groups": cmdGroups, "group": cmdGroups,
		"apps": cmdApps, "app": cmdApps, "zones": cmdZones, "zone": cmdZones,
		"grant": cmdGrant, "grants": cmdGrants, "policies": cmdPolicies, "policy": cmdPolicies,
		"keys": cmdKeys, "key": cmdKeys, "sa": cmdServiceAccounts, "service-accounts": cmdServiceAccounts,
		"audit": cmdAudit, "access": cmdAccess,
	}
	name := args[0]
	if name == "help" || name == "-h" || name == "--help" {
		fmt.Print(usage)
		return
	}
	if name == "-v" || name == "--version" {
		name = "version"
	}
	cmd, ok := cmds[name]
	if !ok {
		fmt.Fprintf(os.Stderr, "latch: unknown command %q\n\n%s", name, usage)
		os.Exit(2)
	}
	if err := cmd(args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "latch:", err)
		os.Exit(1)
	}
}
