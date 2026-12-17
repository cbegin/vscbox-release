// Package secrets is what vscbox knows about credentials: the well-known
// keys, their aliases, .secrets and secrets.bindings.
package secrets

// Aliases is every credential alias, in order.
//
// Well-known credentials, by the name people use rather than the variable the
// tool happens to read. `vscbox secret <ws> claude` beats asking anyone to type
// CLAUDE_CODE_OAUTH_TOKEN, and it means adding a vendor is an entry in a table
// rather than a command of its own.
//
// An alias is command-line surface ONLY. .secrets and secrets.bindings always
// store the resolved KEY, so this table can be renamed, re-pointed or dropped
// later without invalidating a workspace created today.
//
// Aliases are lowercase and a KEY must start uppercase, so the two namespaces
// cannot collide and an unknown lowercase word fails closed as "no such alias"
// rather than quietly creating a variable nothing reads.
var Aliases = []string{"claude", "claude-api", "github", "openai", "openrouter", "gemini", "opencode", "xai"}

// CredentialAlias is the KEY an alias stands for. The domains
// and header come from BuiltinBinding on that key, so bindings stay defined in
// one place.
func CredentialAlias(alias string) (string, bool) {
	switch alias {
	case "claude":
		return "CLAUDE_CODE_OAUTH_TOKEN", true
	case "claude-api":
		return "ANTHROPIC_API_KEY", true
	case "github":
		return "GH_TOKEN", true
	case "openai":
		return "OPENAI_API_KEY", true
	case "openrouter":
		return "OPENROUTER_API_KEY", true
	case "gemini":
		return "GEMINI_API_KEY", true
	case "opencode":
		return "OPENCODE_API_KEY", true
	case "xai":
		return "XAI_API_KEY", true
	}
	return "", false
}

// BuiltinBinding is the binding of a credential vscbox knows.
func BuiltinBinding(key string) (Binding, bool) {
	switch key {
	case "ANTHROPIC_API_KEY":
		return Binding{Key: key, Domains: "api.anthropic.com", Header: "x-api-key"}, true
	case "CLAUDE_CODE_OAUTH_TOKEN":
		return Binding{Key: key, Domains: "api.anthropic.com", Header: "authorization"}, true
	case "GH_TOKEN", "GITHUB_TOKEN":
		return Binding{Key: key, Domains: "github.com,api.github.com", Header: "authorization"}, true
	// The providers OpenCode (and Codex, Antigravity CLI, Grok CLI, Aider) reach. Each header
	// matches what that provider's API expects on the wire.
	case "OPENAI_API_KEY":
		return Binding{Key: key, Domains: "api.openai.com", Header: "authorization"}, true
	case "OPENROUTER_API_KEY":
		return Binding{Key: key, Domains: "openrouter.ai", Header: "authorization"}, true
	case "GEMINI_API_KEY":
		return Binding{Key: key, Domains: "generativelanguage.googleapis.com", Header: "x-goog-api-key"}, true
	case "OPENCODE_API_KEY":
		return Binding{Key: key, Domains: "opencode.ai", Header: "authorization"}, true
	case "XAI_API_KEY":
		return Binding{Key: key, Domains: "api.x.ai", Header: "authorization"}, true
	}
	return Binding{}, false
}
