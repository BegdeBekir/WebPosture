"""WebPosture — the security posture of many web sites at once: HTTPS redirect and HSTS, certificate (expiry, self-signed,
name mismatch, weak key) and legacy TLS 1.0 / 1.1, security headers (CSP, frame protection, nosniff, referrer
policy), cookie flags, CORS (reflected or null origins with credentials), HTTP methods (TRACE, PUT / DELETE in
Allow), Host-header injection, version disclosure, verbose errors and default pages. One table row per site; for
cipher-level TLS detail use TLSAudit."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from . import __version__
from . import _core as core
from . import _tls as tls
from . import _web as web
from . import _x509 as x509

COLUMNS = [("url", "URL"), ("status", "STATUS"), ("title", "TITLE"), ("server", "SERVER"), ("tls", "TLS"), ("grade", "GRADE"), ("issues", "ISSUES")]
VERSION_HDRS = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "x-drupal-cache", "x-runtime",
                "x-version", "x-jenkins", "x-varnish"]
DEFAULT_PAGES = [(rb"Welcome to nginx!", "nginx default page"), (rb"Apache2 (?:Ubuntu|Debian) Default Page|It works!", "Apache default page"),
                 (rb"IIS Windows Server|iisstart\.png", "IIS default page"), (rb"Test Page for the (?:Apache|Nginx) HTTP Server", "test page"),
                 (rb"Apache Tomcat/\d", "Tomcat default page"), (rb"Welcome to CentOS|Welcome to Fedora", "OS default page")]
TRACE_RX = re.compile(rb"Traceback \(most recent call last\)|at [\w.$<>]+ \([^)]*\.js:\d+:\d+\)|<b>(?:Fatal error|Warning)</b>:|"
                      rb"Stack trace:|Exception Details:|Server Error in '/' Application|java\.lang\.\w+Exception|"
                      rb"Whitelabel Error Page|DEBUG = True|Laravel|Symfony\\Component|SQLSTATE\[", re.I)
WEIGHT = {"critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0}
CANARY = "webposture-check.invalid"


class Site:
    def __init__(self, u: web.URL, args):
        self.u, self.args = u, args
        self.hdr = web.headers_from(args)
        self.issues: list = []
        self.findings: list = []
        self.row = {"url": u.origin + web.path_only(u), "status": "", "title": "", "server": "", "tls": "", "grade": "", "issues": "",
                    "host": u.host, "port": u.port}

    def get(self, url, method="GET", extra=None, follow=0):
        h = dict(self.hdr)
        h.update(extra or {})
        return web.try_fetch(url, method=method, headers=h, timeout=self.args.timeout, follow=follow, limit=1 << 20)

    def add(self, check, sev, title, detail, ev, rem):
        self.issues.append((check, sev))
        self.findings.append(core.Finding(self.u.host, self.u.port, check, title, sev, detail, ev, rem))

    # ------------------------------------------------------------------ checks
    def run(self):
        u = self.u
        r = self.get(str(u), follow=5)
        if r is None:
            self.row["status"] = "unreachable"
            return
        final = web.parse_url(r.url)
        self.row.update(status=r.status, title=web.title_of(r.body)[:50], server=(r.header("server") or r.header("x-powered-by"))[:30])
        https = final.tls
        if not u.tls:
            self.redirect(u, r)
        if https:
            self.cert(final)
            self.hsts(final, r)
        self.headers(final, r)
        self.cookies(final, r)
        self.disclosure(final, r)
        if not self.args.no_active:
            self.cors(final)
            self.methods(final)
            self.host_header(final)
            self.errors(final)
        score = 100 - sum(WEIGHT[s] for _, s in self.issues)
        self.row["grade"] = "A" if score >= 95 else "B" if score >= 85 else "C" if score >= 70 else "D" if score >= 50 else "F"
        self.row["issues"] = len([1 for _, s in self.issues if s != "info"])
        self.row["checks"] = sorted({c for c, _ in self.issues})

    def redirect(self, u, r):
        first = r.history[0] if r.history else None
        if web.parse_url(r.url).tls and first:
            if first[0] in (301, 308):
                return
            self.add("web-redirect-temporary", "info", "HTTP redirects to HTTPS with a temporary %d" % first[0],
                     "%s → %s uses %d; browsers will keep trying HTTP first." % (u.origin, r.url, first[0]), {"chain": r.history},
                     "Use a permanent 301 / 308 redirect (and HSTS).")
            return
        https = web.try_fetch("https://%s/" % u.host, headers=self.hdr, timeout=self.args.timeout)
        if https is not None:
            self.add("web-no-https-redirect", "medium", "HTTP site does not redirect to HTTPS", "%s answers %d over plain HTTP while "
                     "HTTPS is available; credentials and cookies can be read and changed on the network." % (u.origin, r.status),
                     {"url": u.origin, "status": r.status}, "Redirect every HTTP request to HTTPS with 301 and enable HSTS.")
        else:
            sev = "medium" if re.search(rb"(?i)type=[\"']?password", r.body[:262144]) else "low"
            self.add("web-http-only", sev, "Site is served over plain HTTP only%s" % (" (with a password form)" if sev == "medium" else ""),
                     "%s has no HTTPS%s." % (u.origin, "; its page asks for a password" if sev == "medium" else ""), {"url": u.origin},
                     "Serve the site over HTTPS only.")

    def cert(self, u):
        try:
            h = tls.probe(web.resolve_host(u.host)[0] if not web.is_ip(u.host) else u.host, u.port, tls.TLS12, sni=u.host, timeout=self.args.timeout)
        except (OSError, IndexError, tls.TLSError):
            h = None
        legacy = []
        if not self.args.no_legacy_tls:
            for v in (tls.TLS10, tls.TLS11):
                try:
                    lh = tls.probe(web.resolve_host(u.host)[0], u.port, v, sni=u.host, timeout=self.args.timeout, want_certificate=False)
                    if lh.accepted and lh.version == v:
                        legacy.append(tls.VERSION_NAMES[v])
                except (OSError, IndexError, tls.TLSError):
                    pass
        self.row["tls"] = ", ".join(["TLSv1.2" if h and h.accepted else "?"] + legacy) if h else "?"
        if legacy:
            self.add("web-legacy-tls", "medium", "Legacy %s accepted" % " / ".join(legacy),
                     "%s:%d completes %s handshakes; these versions are deprecated (RFC 8996) and fail PCI DSS." % (u.host, u.port, " and ".join(legacy)),
                     {"versions": legacy}, "Allow TLS 1.2 and 1.3 only.")
        if not h or not h.certificates:
            return
        c = x509.parse_cert(h.certificates[0])
        if not c:
            return
        self.row["cert_subject"], self.row["cert_expires"] = c.get("subject", ""), c.get("not_after", "")
        if c.get("expired"):
            self.add("web-cert-expired", "high", "Certificate expired on %s" % c["not_after"][:10], "The certificate of %s (%s) is expired." % (u.host, c["subject"]),
                     {"subject": c["subject"], "not_after": c["not_after"]}, "Renew the certificate; automate renewal (ACME).")
        else:
            try:
                left = (datetime.fromisoformat(c["not_after"]) - datetime.now(timezone.utc)).days
            except (ValueError, TypeError):
                left = 999
            if left < self.args.expiry_days:
                self.add("web-cert-expiring", "low", "Certificate expires in %d day(s)" % left, "The certificate of %s expires on %s." % (u.host, c["not_after"][:10]),
                         {"not_after": c["not_after"], "days": left}, "Renew it before it expires; automate renewal.")
        if c.get("self_signed"):
            self.add("web-cert-self-signed", "medium", "Self-signed certificate", "%s presents a self-signed certificate (%s); users learn to click "
                     "through warnings and cannot detect interception." % (u.host, c["subject"]), {"subject": c["subject"]},
                     "Use a certificate from a trusted CA (public or the internal enterprise CA).")
        if not web.is_ip(u.host) and not x509.name_matches(c, u.host):
            self.add("web-cert-name-mismatch", "medium", "Certificate does not cover %s" % u.host, "The certificate names %s, not %s." % (
                ", ".join(c.get("san") or [x509.common_name(c.get("subject", ""))])[:150], u.host), {"san": c.get("san"), "subject": c.get("subject")},
                "Issue a certificate that includes this host name.")
        if c.get("key") == "RSA" and 0 < c.get("bits", 0) < 2048:
            self.add("web-cert-weak-key", "high", "Certificate key is RSA-%d" % c["bits"], "RSA keys under 2048 bits can be factored.", {"bits": c["bits"]},
                     "Re-issue with RSA-2048+ or ECDSA P-256.")
        if re.search(r"(?i)sha1|md5", c.get("signature", "")):
            self.add("web-cert-weak-signature", "medium", "Certificate signed with %s" % c["signature"], "Browsers reject SHA-1 / MD5 signed certificates.",
                     {"signature": c["signature"]}, "Re-issue with a SHA-256 signature.")

    def hsts(self, u, r):
        v = r.header("strict-transport-security")
        if not v:
            self.add("web-no-hsts", "low", "No HSTS header", "%s does not send Strict-Transport-Security; a network attacker can strip HTTPS on "
                     "the first visit." % u.origin, {}, "Send Strict-Transport-Security: max-age=31536000; includeSubDomains (then preload).")
            return
        m = re.search(r"max-age\s*=\s*\"?(\d+)", v, re.I)
        age = int(m.group(1)) if m else 0
        if age < 15552000:
            self.add("web-hsts-short", "info", "HSTS max-age is short (%d s)" % age, "HSTS: %s" % v, {"hsts": v}, "Use max-age of at least 6 months (15552000).")

    def headers(self, u, r):
        ctype = r.header("content-type").lower()
        if "html" not in ctype:
            return
        csp = r.header("content-security-policy")
        xfo = r.header("x-frame-options")
        missing = []
        if not csp:
            missing.append("Content-Security-Policy")
        elif re.search(r"script-src[^;]*'unsafe-inline'", csp) and "nonce-" not in csp and "strict-dynamic" not in csp:
            self.add("web-csp-weak", "low", "CSP allows inline scripts", "script-src includes 'unsafe-inline' without nonces: the policy does not stop XSS.",
                     {"csp": csp[:300]}, "Use nonces or hashes instead of 'unsafe-inline'.")
        if not xfo and not (csp and "frame-ancestors" in csp):
            self.add("web-clickjacking", "low", "Page can be framed (clickjacking)", "Neither X-Frame-Options nor CSP frame-ancestors is set on %s." % u.origin,
                     {}, "Send X-Frame-Options: DENY (or CSP frame-ancestors 'none' / 'self').")
        if r.header("x-content-type-options").lower() != "nosniff":
            missing.append("X-Content-Type-Options")
        if not r.header("referrer-policy"):
            missing.append("Referrer-Policy")
        if missing:
            self.add("web-missing-headers", "info", "Missing security headers: %s" % ", ".join(missing), "%s does not send %s." % (u.origin, ", ".join(missing)),
                     {"missing": missing}, "Add the headers in the web server or framework.")

    def cookies(self, u, r):
        bad = []
        for c in r.all("set-cookie"):
            name = c.split("=", 1)[0].strip()
            low = c.lower()
            flags = []
            if u.tls and "; secure" not in low and not low.endswith("secure"):
                flags.append("Secure")
            if "httponly" not in low:
                flags.append("HttpOnly")
            if "samesite" not in low:
                flags.append("SameSite")
            elif "samesite=none" in low and "secure" not in low:
                flags.append("Secure (SameSite=None)")
            if flags:
                bad.append({"cookie": name, "missing": flags})
        if bad:
            session = [b for b in bad if re.search(r"(?i)sess|sid|auth|token|jwt|login|remember", b["cookie"])]
            sev = "medium" if session and any("HttpOnly" in b["missing"] or "Secure" in b["missing"] for b in session) else "low"
            self.add("web-cookie-flags", sev, "Cookie(s) without security flags: %s" % ", ".join(b["cookie"] for b in bad[:5]),
                     "; ".join("%s lacks %s" % (b["cookie"], ", ".join(b["missing"])) for b in bad), {"cookies": bad},
                     "Set Secure, HttpOnly and SameSite=Lax (or Strict) on session cookies.")

    def disclosure(self, u, r):
        found = {h: r.header(h) for h in VERSION_HDRS if re.search(r"\d", r.header(h) or "")}
        gen = re.search(rb"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+\d[^\"']*)", r.body[:65536], re.I)
        if gen:
            found["meta generator"] = gen.group(1).decode("utf-8", "replace")
        if found:
            self.add("web-version-disclosure", "info", "Software versions disclosed (%s)" % "; ".join("%s" % v for v in found.values())[:80],
                     "; ".join("%s: %s" % kv for kv in found.items()), {"headers": found},
                     "Hide version numbers (server_tokens off, ServerTokens Prod, expose_php Off, remove X-Powered-By).")
        for rx, what in DEFAULT_PAGES:
            if re.search(rx, r.body[:65536]):
                self.add("web-default-page", "low", "Default page: %s" % what, "%s shows the %s: an unconfigured or forgotten server." % (u.origin, what),
                         {"page": what}, "Remove the default content or the server if it is unused.")
                break
        if re.search(rb"<title>Index of /", r.body[:4096]):
            self.add("web-listing-root", "medium", "Directory listing at %s" % web.path_only(u), "The web root lists its files.", {}, "Disable directory listing.")

    def cors(self, u):
        evil = "https://" + CANARY
        r = self.get(str(u), extra={"Origin": evil})
        if r is None:
            return
        acao, acac = r.header("access-control-allow-origin"), r.header("access-control-allow-credentials").lower() == "true"
        if acao == evil:
            self.add("web-cors-reflect", "high" if acac else "medium", "CORS reflects any origin%s" % (" with credentials" if acac else ""),
                     "A request with Origin: %s is answered with Access-Control-Allow-Origin: %s%s: any web site can read "
                     "%s responses in a visitor's browser." % (evil, acao, " and Allow-Credentials: true" if acac else "", "authenticated" if acac else "the"),
                     {"origin": evil, "acao": acao, "credentials": acac}, "Allow-list trusted origins; never reflect the Origin header with credentials.")
            return
        r2 = self.get(str(u), extra={"Origin": "null"})
        if r2 is not None and r2.header("access-control-allow-origin") == "null" and r2.header("access-control-allow-credentials").lower() == "true":
            self.add("web-cors-null", "medium", "CORS trusts the null origin with credentials", "Sandboxed iframes and data: URLs send Origin: null; "
                     "they can read authenticated responses.", {"acao": "null"}, "Do not allow the null origin.")
        elif acao == "*" and acac:
            self.add("web-cors-wildcard", "low", "CORS wildcard with credentials header", "Access-Control-Allow-Origin: * with Allow-Credentials "
                     "(browsers refuse it, but it shows a permissive policy).", {}, "Allow-list origins.")

    def methods(self, u):
        r = self.get(str(u), method="OPTIONS")
        allow = (r.header("allow") or r.header("access-control-allow-methods")) if r is not None else ""
        risky = [m for m in ("PUT", "DELETE", "PROPFIND", "MKCOL", "MOVE", "COPY") if re.search(r"\b%s\b" % m, allow or "", re.I)]
        t = self.get(str(u), method="TRACE", extra={"X-WebPosture": "trace-test"})
        if t is not None and t.status == 200 and b"x-webposture: trace-test" in t.body.lower():
            self.add("web-trace", "low", "HTTP TRACE enabled", "TRACE echoes the request back (cross-site tracing; leaks headers added by proxies).",
                     {}, "Disable TRACE (TraceEnable off).")
        if risky:
            self.add("web-risky-methods", "low", "Server advertises %s" % ", ".join(risky), "OPTIONS answers Allow: %s. Check whether these methods "
                     "really work without authentication (WebDAV)." % allow, {"allow": allow},
                     "Disable WebDAV / unused methods in the server configuration.")

    def host_header(self, u):
        r = self.get(str(u), extra={"Host": CANARY, "X-Forwarded-Host": CANARY})
        if r is None:
            return
        loc = r.header("location")
        if CANARY in loc or CANARY.encode() in r.body[:262144]:
            where = "Location header" if CANARY in loc else "page body"
            self.add("web-host-header", "medium", "Host header injection (reflected in the %s)" % where,
                     "A request with Host / X-Forwarded-Host: %s is reflected in the %s: password-reset links and caches can be poisoned." % (CANARY, where),
                     {"where": where, "location": loc[:200]}, "Use a fixed, configured host name for absolute URLs; reject unknown Host headers.")

    def errors(self, u):
        for path in ("/%s%%ff%%00" % web.rand_token(6), "/%s'\"<>" % web.rand_token(6), "/?%s[]=1" % web.rand_token(4)):
            r = self.get(u.origin + path)
            if r is None:
                continue
            m = TRACE_RX.search(r.body[:262144])
            if m:
                self.add("web-verbose-errors", "medium", "Verbose error page (%s)" % m.group(0).decode("utf-8", "replace")[:40],
                         "%s%s returns %d with debugging details (%s)." % (u.origin, path, r.status, m.group(0).decode("utf-8", "replace")[:60]),
                         {"request": path, "status": r.status}, "Turn off debug mode and show generic error pages in production.")
                return


def scan(u, args):
    s = Site(u, args)
    s.run()
    return s


async def run(args) -> int:
    web.setup(args)
    urls = web.load_urls(args, default_scheme=args.scheme)
    if not urls:
        raise core.TargetError("no URLs given")
    if args.both and not args.from_results:
        more = []
        for u in urls:
            other = web.parse_url("%s://%s/" % ("http" if u.tls else "https", u.host))
            more.append(other)
        urls += [m for m in more if (m.scheme, m.host) not in {(x.scheme, x.host) for x in urls}]
    report = core.Report("webposture", __version__, targets=len(urls))
    sites = await core.run_all(urls, lambda u: scan(u, args), args.concurrency, args.rate, not args.quiet, "sites")
    for s in sites:
        if s is None:
            continue
        report.results.append(s.row)
        report.findings += s.findings
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("webposture", "Security posture of many web sites: HTTPS / HSTS, certificate and legacy TLS, security headers, cookie flags, "
                         "CORS, HTTP methods, Host-header injection, version disclosure, verbose errors, default pages — one graded row per site.",
                         __version__, epilog="examples:\n  webposture --from subdomainhunt.json -o posture.json\n"
                                             "  webposture -iL sites.txt --both\n  webposture https://www.example.com --no-active")
    web.add_web_args(p)
    g = p.add_argument_group("posture")
    g.add_argument("--scheme", choices=["https", "http"], default="https", help="scheme for targets given without one (default https)")
    g.add_argument("--both", action="store_true", help="test http:// and https:// of every host")
    g.add_argument("--no-active", action="store_true", help="passive checks only (no CORS / OPTIONS / TRACE / Host / error probes)")
    g.add_argument("--no-legacy-tls", action="store_true", help="skip the TLS 1.0 / 1.1 handshakes")
    g.add_argument("--expiry-days", type=int, default=30, help="warn when the certificate expires within this many days (default 30)")
    p.set_defaults(timeout=8.0, concurrency=24)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
