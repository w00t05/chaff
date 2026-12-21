package main

// Salted subcommand verbs. The long-running components are visible in
// /proc/<pid>/cmdline, so a literal "guard"/"divert" there is an on-host tell an
// attacker can grep for. Each install aliases these verbs to a per-install token
// derived from the salt; the installer runs the components under the alias, so
// cmdline shows only opaque words. Plaintext verbs still work (operator
// convenience + backward compatibility) — both map to the same handler.
//
// Operator verbs (learn/install/gen/sandbox/...) stay plaintext: they are run by
// hand and are not the long-lived processes an attacker enumerates.
var longRunningVerbs = []string{"guard", "divert", "honeypot", "defend", "watch", "watchwin"}

// verbOf is this install's opaque alias for a canonical component verb.
func verbOf(salt uint64, canonical string) string {
	return lword(rngOf(h64(salt, "verb", canonical)), 8)
}

// resolveVerb maps a salted alias back to its canonical verb for this policy;
// ok is false for anything that is not one of this install's aliases.
func resolveVerb(p Policy, arg string) (string, bool) {
	s := saltOf(p)
	for _, v := range longRunningVerbs {
		if verbOf(s, v) == arg {
			return v, true
		}
	}
	return "", false
}
