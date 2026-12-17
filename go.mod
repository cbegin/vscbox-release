module github.com/cbegin/vscbox

// vscbox (cmd/vscbox) and its web console (webui/), built as two separate
// binaries from one module so both share internal/vault.
// No require lines, deliberately: the standard library only, built with
// GOPROXY=off, so a build that needed a module would fail rather than fetch
// one. webui/ only imports internal/vault from root internal/.

go 1.25
