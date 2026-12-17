# vscbox egress proxy: a mitmproxy addon. Part of vscbox; see LICENSE.
#
# The box (the editor and every container under services/) sits on a Docker
# network with no route out. This proxy is the only way out, and it lets a
# connection through only when both hold:
#
#   1. the host the box asked for is in the workspace's egress.allow;
#   2. every address that host resolves to is a public one. Loopback, private,
#      link-local, CGNAT and the VM's gateway (which Lima forwards to your
#      Mac's 127.0.0.1) are refused, so an allowlisted name that points at
#      one of them does not become a way into your Mac or the VM.
#
# The name is resolved here, once, and the connection is pinned to the address
# that was checked, so a DNS answer that changes in between (rebinding) cannot
# swap in a private one.
#
# TLS is passed through untouched, except to the domains a credential is bound
# to (secrets.bindings). For those only, mitmdump runs with --allow-hosts and
# the workspace's own CA, which the box trusts and which is name-constrained to
# exactly those domains. Inside such a connection the box's requests carry a
# placeholder where the credential goes; the real value is put in here, in the
# one header the binding names, and only when the name the box CONNECTed to,
# the TLS SNI and the Host header all name the bound domain. The box never
# holds the real value. Responses have it swapped back for the placeholder.
#
# vscbox validates egress.allow and secrets.bindings on your Mac before
# starting this, and passes them in the environment; this file re-checks every
# entry anyway and ignores (and logs) one it cannot parse, rather than
# trusting its input.
#
# The policy half below uses only the standard library, and runs under Python
# 3.9 (the version macOS ships) so vscbox's test suite can check it without a
# container. mitmproxy is imported only inside the hooks.

import ipaddress
import os
import socket
import sys
import time

# The ports an entry without one allows.
DEFAULT_PORTS = (80, 443)

# Names that mean "your Mac" or "this machine" before anything is resolved.
HOST_ALIASES = (
    "localhost",
    "host.docker.internal",
    "host.lima.internal",
    "gateway.docker.internal",
)

# The Lima user-v2 gateway: connections to it land on your Mac's 127.0.0.1.
VM_GATEWAY = ipaddress.ip_address("192.168.5.2")

# Refused after resolution, first match wins (so the reason is the specific
# one). IPv4-mapped IPv6 addresses are unwrapped and checked as IPv4 first.
BLOCKED = [
    (ipaddress.ip_network(n), why)
    for n, why in (
        ("127.0.0.0/8", "a loopback address"),
        ("10.0.0.0/8", "a private address"),
        ("172.16.0.0/12", "a private address"),
        ("192.168.0.0/16", "a private address"),
        ("169.254.0.0/16", "a link-local address"),
        ("100.64.0.0/10", "a shared (CGNAT) address"),
        ("0.0.0.0/8", "a reserved address"),
        ("192.0.0.0/24", "a reserved address"),
        ("198.18.0.0/15", "a reserved address"),
        ("224.0.0.0/4", "a multicast address"),
        ("240.0.0.0/4", "a reserved address"),
        ("::1/128", "a loopback address"),
        ("::/96", "a reserved address"),
        ("fc00::/7", "a private address"),
        ("fe80::/10", "a link-local address"),
        ("ff00::/8", "a multicast address"),
        ("64:ff9b::/96", "a NAT64 address"),
        ("2002::/16", "a 6to4 address"),
    )
]

# Never exempted by EGRESS_ALLOW_PRIVATE, whatever it says: these reach your
# Mac or the VM itself, never a corporate host.
NEVER_EXEMPT = [
    ipaddress.ip_network(n)
    for n in ("127.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10", "192.168.5.2/32")
]

# Private ranges eligible for exact IP literals in egress.allow when also
# covered by EGRESS_ALLOW_PRIVATE; matches Go's privateExemptionRanges.
PRIVATE_EXEMPTIBLE = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
]


def _label_ok(label):
    if not label or len(label) > 63:
        return False
    if label[0] == "-" or label[-1] == "-":
        return False
    return all(c.isalnum() and c.isascii() or c in "-_" for c in label)


def normalize_host(host):
    """Lowercase, no trailing dot, IPv6 brackets removed."""
    host = (host or "").strip().lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if host.endswith("."):
        host = host[:-1]
    return host


def ip_literal(host):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def format_host(host):
    """Canonical host for logs and hints: IPv6 literals bracketed, others plain."""
    h = normalize_host(host)
    ip = ip_literal(h)
    if ip is not None:
        return "[%s]" % ip if ip.version == 6 else str(ip)
    return h


def _is_never_exempt_ip(ip):
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip == VM_GATEWAY:
        return True
    return any(ip.version == n.version and ip in n for n in NEVER_EXEMPT)


def _is_private_exemption_target(ip):
    if ip.version == 6 and ip.ipv4_mapped is not None:
        return False
    if _is_never_exempt_ip(ip):
        return False
    return any(ip.version == n.version and ip in n for n in PRIVATE_EXEMPTIBLE)


def is_exempt_private(ip, exempt):
    """True iff ip is a non-never-exempt private IP covered by exempt."""
    if not _is_private_exemption_target(ip):
        return False
    return any(ip.version == net.version and ip in net for net in exempt)


def _parse_port(p):
    if not p or not p.isdigit() or not p.isascii() or len(p) > 5:
        return None
    n = int(p)
    return n if 1 <= n <= 65535 else None


def parse_ip_entry(entry):
    """One exact private IP egress.allow entry -> (ip_obj, port or None), or None.

    Accepts dotted IPv4 (no leading-zero octets) and bracketed IPv6, with an
    optional :port. Rejects CIDRs, zone IDs, IPv4-mapped IPv6, public IPs, and
    never-exempt addresses (loopback, link-local, VM gateway).
    """
    entry = (entry or "").strip().lower()
    if not entry or "/" in entry:
        return None
    port = None
    if entry.startswith("["):
        end = entry.find("]")
        if end < 0:
            return None
        host_part, rest = entry[1:end], entry[end + 1:]
        if "%" in host_part:
            return None
        if rest:
            if not rest.startswith(":"):
                return None
            port = _parse_port(rest[1:])
            if port is None:
                return None
        ip = ip_literal(host_part)
        if ip is None or ip.version != 6 or ip.ipv4_mapped is not None:
            return None
    elif entry.count(":") <= 1:
        host_part = entry
        if ":" in entry:
            host_part, p = entry.split(":", 1)
            port = _parse_port(p)
            if port is None:
                return None
        octets = host_part.split(".")
        if len(octets) != 4 or not all(o.isdigit() and o.isascii() and o == str(int(o)) for o in octets):
            return None
        ip = ip_literal(host_part)
        if ip is None or ip.version != 4:
            return None
    else:
        return None
    if not _is_private_exemption_target(ip):
        return None
    return ip, port


def parse_entry(entry):
    """One egress.allow entry -> (labels, port or None), or None if invalid.

    labels is the host split on dots, leftmost first. A leftmost '*' matches
    exactly one label and '**' one or more; neither may appear elsewhere, and
    at least two literal labels must follow one.
    """
    entry = entry.strip().lower()
    port = None
    if entry.count(":") == 1:
        entry, p = entry.split(":")
        if not p.isdigit() or not 1 <= int(p) <= 65535:
            return None
        port = int(p)
    elif ":" in entry:
        return None
    if entry.endswith("."):
        entry = entry[:-1]
    labels = entry.split(".")
    if len(labels) < 2 or ip_literal(entry) is not None:
        return None
    if labels[-1].isdigit():
        return None
    first = 1 if labels[0] in ("*", "**") else 0
    if first and len(labels) - first < 2:
        return None
    if not all(_label_ok(lb) for lb in labels[first:]):
        return None
    if entry in HOST_ALIASES or entry.endswith(".localhost"):
        return None
    return labels, port


def _labels_match(pattern, labels):
    if pattern[0] == "**":
        rest = pattern[1:]
        return len(labels) > len(rest) and labels[len(labels) - len(rest):] == rest
    if pattern[0] == "*":
        return len(labels) == len(pattern) and labels[1:] == pattern[1:]
    return labels == pattern


class Allowlist:
    def __init__(self, text):
        self.rules = []
        self.bad = []
        for entry in (text or "").split():
            rule = parse_entry(entry)
            if rule is not None:
                self.rules.append(("host", rule[0], rule[1]))
                continue
            ip_rule = parse_ip_entry(entry)
            if ip_rule is not None:
                self.rules.append(("ip", ip_rule[0], ip_rule[1]))
                continue
            self.bad.append(entry)

    def allows(self, host, port):
        h = normalize_host(host)
        ip = ip_literal(h)
        if ip is not None:
            if ip.version == 6 and ip.ipv4_mapped is not None:
                return False
            for kind, target, rport in self.rules:
                if kind != "ip":
                    continue
                if rport is None:
                    if port not in DEFAULT_PORTS:
                        continue
                elif port != rport:
                    continue
                if target == ip:
                    return True
            return False
        labels = h.split(".")
        for kind, pattern, rport in self.rules:
            if kind != "host":
                continue
            if rport is None:
                if port not in DEFAULT_PORTS:
                    continue
            elif port != rport:
                continue
            if _labels_match(pattern, labels):
                return True
        return False


def parse_exempt(text):
    """EGRESS_ALLOW_PRIVATE: whitespace-separated CIDRs. Returns (nets, bad)."""
    nets, bad = [], []
    for c in (text or "").split():
        try:
            nets.append(ipaddress.ip_network(c, strict=False))
        except ValueError:
            bad.append(c)
    return nets, bad


def blocked_reason(addr, exempt=()):
    """Why this address is refused, or None if it may be connected to."""
    ip = ipaddress.ip_address(addr)
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip == VM_GATEWAY:
        return "the VM's gateway, which forwards to your Mac's 127.0.0.1"
    for net in exempt:
        if ip.version == net.version and ip in net:
            if not any(ip.version == n.version and ip in n for n in NEVER_EXEMPT):
                return None
    for net, why in BLOCKED:
        if ip.version == net.version and ip in net:
            return why
    return None


class Verdict:
    def __init__(self, ok, reason="", address=None):
        self.ok = ok
        self.reason = reason
        self.address = address  # the checked address to connect to


def check_name(host, port, allow, exempt=()):
    """Everything that can be decided before resolving. Verdict or None."""
    h = normalize_host(host)
    if not h:
        return Verdict(False, "the request names no host")
    ip = ip_literal(h)
    if ip is not None:
        why = blocked_reason(h, exempt)
        if why:
            return Verdict(False, "%s is %s" % (h, why))
        if ip.version == 6 and ip.ipv4_mapped is not None:
            return Verdict(False, "%s is an address; egress.allow names hosts" % h)
        if not is_exempt_private(ip, exempt):
            return Verdict(False, "%s is an address; egress.allow names hosts" % h)
        if not allow.allows(h, port):
            return Verdict(False, "%s:%d is not in egress.allow" % (format_host(h), port))
        return Verdict(True, address=str(ip))
    if h in HOST_ALIASES or h.endswith(".localhost"):
        return Verdict(False, "%s names your Mac or this machine" % h)
    if not allow.allows(h, port):
        return Verdict(False, "%s:%d is not in egress.allow" % (h, port))
    return None


def check_addresses(host, addresses, exempt):
    """Verdict on what host resolved to: every address must be allowed."""
    h = normalize_host(host)
    if not addresses:
        return Verdict(False, "%s does not resolve" % h)
    for a in addresses:
        why = blocked_reason(a, exempt)
        if why:
            return Verdict(False, "%s resolves to %s, %s" % (h, a, why))
    v4 = [a for a in addresses if ip_literal(a).version == 4]
    return Verdict(True, address=(v4 or addresses)[0])


def decide(host, port, allow, exempt, resolve):
    """The whole decision, with resolve(host, port) -> [address, ...]."""
    v = check_name(host, port, allow, exempt)
    if v is not None:
        return v
    try:
        addresses = resolve(normalize_host(host), port)
    except OSError:
        addresses = []
    return check_addresses(host, addresses, exempt)


# ------------------------------------------------------- credential binding ----
class Binding:
    def __init__(self, key, domains, header, placeholder, real):
        self.key = key
        self.domains = domains  # set of exact host names, port 443 only
        self.header = header  # lowercase header name
        self.placeholder = placeholder
        self.real = real


def _token_ok(s):
    return len(s) >= 12 and all(33 <= ord(c) <= 126 for c in s)


def parse_bindings(text, getenv):
    """EGRESS_BINDINGS: one "KEY domain,domain header placeholder" per line.

    The real value is getenv("EGRESS_SECRET_" + KEY). Returns (bindings, bad):
    a line that does not parse, names a wildcard or a port, or has no usable
    value is left out and reported, never half-used.
    """
    out, bad = [], []
    for line in (text or "").splitlines():
        f = line.split()
        if not f:
            continue
        if len(f) != 4:
            bad.append(line.strip())
            continue
        key, doms, header, ph = f
        domains = set()
        ok = key.replace("_", "a").isalnum() and not key[0].isdigit()
        for d in doms.split(","):
            d = normalize_host(d)
            r = parse_entry(d)
            if r is None or r[1] is not None or r[0][0] in ("*", "**"):
                ok = False
            domains.add(d)
        real = getenv("EGRESS_SECRET_" + key) or ""
        if not (ok and header.replace("-", "a").isalnum() and _token_ok(ph)
                and _token_ok(real) and len(ph) == len(real) and ph != real):
            bad.append(key)
            continue
        out.append(Binding(key, domains, header.lower(), ph, real))
    return out, bad


def injection_host(connect_host, sni, host_header):
    """The host a credential may be put in for, or None.

    All three names must agree: what the box CONNECTed to (checked against
    egress.allow), the TLS SNI (what the proxy's certificate was made for)
    and the Host header (where the request says it is going). A request that
    names another site inside a tunnel gets nothing.
    """
    h = normalize_host(host_header or "")
    if h.endswith(":443"):
        h = h[:-4]
    names = [normalize_host(connect_host or ""), normalize_host(sni or ""), h]
    if not names[0] or any(n != names[0] for n in names):
        return None
    return names[0]


def inject_value(value, placeholder, real):
    """One header value with the placeholder replaced by the real value, or
    None if the placeholder is not in it. `Basic` credentials are decoded,
    replaced and re-encoded, which is how git sends a token."""
    import base64

    if placeholder in value:
        return value.replace(placeholder, real)
    scheme, _, rest = value.partition(" ")
    if scheme.lower() == "basic" and rest:
        try:
            decoded = base64.b64decode(rest.strip(), validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return None
        if placeholder in decoded:
            again = decoded.replace(placeholder, real).encode("utf-8")
            return scheme + " " + base64.b64encode(again).decode("ascii")
    return None


def scrub_bytes(data, bindings):
    """Real values in a response replaced by their placeholders. Lengths are
    equal (vscbox makes each placeholder as long as its value), so a body's
    Content-Length stays right."""
    for b in bindings:
        data = data.replace(b.real.encode(), b.placeholder.encode())
    return data


# --------------------------------------------------------------- mitmproxy ----
def _log(word, target, reason=""):
    line = "%s %-5s %s" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), word, target)
    if reason:
        line += "  (" + reason + ")"
    print(line, flush=True)


async def _resolve(host, port):
    import asyncio

    infos = await asyncio.get_running_loop().getaddrinfo(
        host, port, type=socket.SOCK_STREAM
    )
    seen = []
    for info in infos:
        a = info[4][0]
        if a not in seen:
            seen.append(a)
    return seen


class Egress:
    def __init__(self):
        self.workspace = os.environ.get("EGRESS_WORKSPACE", "<name>")
        self.allow = Allowlist(os.environ.get("EGRESS_ALLOW", ""))
        self.exempt, bad = parse_exempt(os.environ.get("EGRESS_ALLOW_PRIVATE", ""))
        self.bindings, badb = parse_bindings(os.environ.get("EGRESS_BINDINGS", ""), os.environ.get)
        for entry in self.allow.bad + bad:
            _log("skip", entry, "not a valid entry; ignored")
        for key in badb:
            _log("skip", key, "not a valid credential binding; nothing is injected for it")
        # Per client connection: the host it CONNECTed to (after the gate let
        # it through), and the address that was checked and pinned for it.
        self.connect_host = {}
        self.pinned = {}
        _log("ready", "%d allowlist entries, %d credential bindings" % (len(self.allow.rules), len(self.bindings)))

    def _refuse(self, flow, host, port, reason):
        from mitmproxy import http

        target_host = format_host(host)
        _log("deny", "%s:%s" % (target_host, port), reason)
        body = "blocked by vscbox: %s\n" % reason
        # Only a missing entry is fixed by `vscbox allow`. An address the proxy
        # refuses stays refused whatever egress.allow says.
        if reason.endswith("is not in egress.allow"):
            hint = "vscbox allow %s %s" % (self.workspace, target_host)
            if port not in DEFAULT_PORTS:
                hint += ":%d" % port
            body += "If the box should reach it, run on your Mac:  %s\n" % hint
        flow.response = http.Response.make(
            403, body, {"Content-Type": "text/plain", "X-Vscbox-Egress": "denied"}
        )

    async def _gate(self, flow):
        host, port = flow.request.host, flow.request.port
        v = check_name(host, port, self.allow, self.exempt)
        if v is None:
            try:
                addresses = await _resolve(normalize_host(host), port)
            except OSError:
                addresses = []
            v = check_addresses(host, addresses, self.exempt)
        if not v.ok:
            self._refuse(flow, host, port, v.reason)

    # CONNECT host:port — HTTPS, and anything else tunnelled (git over SSH).
    async def http_connect(self, flow):
        await self._gate(flow)
        if flow.response is None:
            self.connect_host[flow.client_conn.id] = normalize_host(flow.request.host)

    def client_disconnected(self, client):
        self.connect_host.pop(client.id, None)
        self.pinned.pop(client.id, None)

    # Two kinds of request reach this hook. A plain http:// request through
    # the proxy is checked like a CONNECT. A request inside a tunnel the proxy
    # decrypts — only ever to a credential domain — was checked at CONNECT;
    # here it may get its credential.
    async def requestheaders(self, flow):
        if not flow.client_conn.tls_established:
            await self._gate(flow)
            return
        self._inject(flow)
        flow.request.stream = True  # never hold a git push or an upload in memory

    def _inject(self, flow):
        host = injection_host(
            self.connect_host.get(flow.client_conn.id), flow.client_conn.sni, flow.request.host_header
        )
        for b in self.bindings:
            values = flow.request.headers.get_all(b.header)
            if not any(b.placeholder in v or v.lower().startswith("basic ") for v in values):
                continue
            if host is None or host not in b.domains:
                if any(b.placeholder in v for v in values):
                    _log("skip", b.key, "placeholder sent to %s, which it is not bound to (or the names disagree)"
                         % (flow.request.host_header or "?"))
                continue
            new = [inject_value(v, b.placeholder, b.real) for v in values]
            if any(n is not None for n in new):
                flow.request.headers.set_all(b.header, [n if n is not None else v for n, v in zip(new, values)])
                _log("inject", host, "%s in %s" % (b.key, b.header))

    # Responses from a credential domain: the real value, should one ever come
    # back (an API that echoes the request), is swapped for its placeholder in
    # the headers and, as the body streams past, in every chunk. A value split
    # across two chunks is missed: best effort, on top of the box never
    # having been given it.
    def responseheaders(self, flow):
        if not flow.client_conn.tls_established or not self.bindings:
            return
        bindings = self.bindings
        for name in {k.lower() for k in flow.response.headers.keys()}:
            values = flow.response.headers.get_all(name)
            scrubbed = list(values)
            for b in bindings:
                scrubbed = [v.replace(b.real, b.placeholder) for v in scrubbed]
            if scrubbed != values:
                flow.response.headers.set_all(name, scrubbed)
        flow.response.stream = lambda chunk: scrub_bytes(chunk, bindings)

    # Every upstream connection, whatever asked for it: the authoritative
    # check. Resolve again, refuse anything private, and connect to the address
    # that was checked rather than letting mitmproxy resolve the name itself.
    # Inside a decrypted tunnel mitmproxy may reconnect to the address pinned
    # for it; that one address is accepted again, and checked again.
    async def server_connect(self, data):
        host, port = data.server.address
        if self.pinned.get(data.client.id) == (host, port):
            why = blocked_reason(host, self.exempt)
            if why:
                data.server.error = "blocked by vscbox: %s is %s" % (host, why)
            return
        try:
            v = check_name(host, port, self.allow, self.exempt)
            if v is None:
                addresses = await _resolve(normalize_host(host), port)
                v = check_addresses(host, addresses, self.exempt)
        except OSError as e:
            v = Verdict(False, "%s: %s" % (host, e))
        if not v.ok:
            _log("deny", "%s:%s" % (format_host(host), port), v.reason)
            data.server.error = "blocked by vscbox: " + v.reason
            return
        _log("allow", "%s:%s" % (format_host(host), port), v.address)
        self.pinned[data.client.id] = (v.address, port)
        data.server.address = (v.address, port)


if "mitmproxy" in sys.modules:
    addons = [Egress()]
