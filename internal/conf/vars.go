package conf

import "strings"

// Vars is a namespace settings are read from: the process environment (Env)
// or a loaded configuration (Config).
type Vars interface {
	// Lookup is the variable's value and whether it is set, even to "".
	Lookup(k string) (string, bool)
}

// Namespace is a Vars that loading writes to.
type Namespace interface {
	Vars
	// Set is `K=v`.
	Set(k, v string)
}

func get(v Vars, k string) string { s, _ := v.Lookup(k); return s }

// NonEmpty is whether k is set to something, the test loading and Source
// make: a value of only newlines reads as empty. Kept as it is, though it
// is bash's $(…) reading: it reads the user's environment, and the layering
// that rests on it is pinned on purpose (TestLoadLayers).
func NonEmpty(v Vars, k string) bool { return strings.TrimRight(get(v, k), "\n") != "" }

// GlobalConfOf is the global config file v names:
// ${VSCBOX_CONFIG:-$VSCBOX_HOME/vscbox.conf}. A config file may set
// VSCBOX_CONFIG when the environment left it empty (see Config), so after
// loading it is the loaded namespace's answer that counts.
func GlobalConfOf(v Vars) string {
	return Or(get(v, "VSCBOX_CONFIG"), get(v, "VSCBOX_HOME")+"/vscbox.conf")
}

// VscboxHomeOf is ${VSCBOX_HOME:-$HOME/.vscbox}, which vscbox fixes before any
// file is read.
func VscboxHomeOf(v Vars) string {
	return Or(get(v, "VSCBOX_HOME"), get(v, "HOME")+"/.vscbox")
}

// without is v with k unset: `( unset K; … )`.
type without struct {
	v Vars
	k string
}

func (w without) Lookup(k string) (string, bool) {
	if k == w.k {
		return "", false
	}
	return w.v.Lookup(k)
}
