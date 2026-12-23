#!/usr/bin/env python3
"""app-shield route probe.

Given a base URL that YOU OWN and a list of route paths, it sends one request
per route WITHOUT credentials and reports which routes answer anyway.

Rules of use:
  * Run it only against a system you own or are authorised in writing to test.
    Probing someone else's system may be illegal.
  * It sends GET, HEAD or OPTIONS only. It has no option to send a
    state-changing method. Check POST/PUT/PATCH/DELETE routes with the static
    scanner and with your own authenticated tests instead.
  * It sends no cookie, no token and no body. It does not follow redirects.
  * It contacts the host of --base-url only. A route must be a path.

Routes file: one path per line. `#` starts a comment. Prefix a line with
`public ` when the route is meant to answer without credentials:

    /api/orders
    /api/admin/users
    public /api/health

Result classes:
  OPEN         2xx without credentials and not marked public  -> finding
  public-ok    2xx and marked public
  protected    401 or 403
  redirect     3xx (not followed; a redirect to a login page is not "open")
  not-found    404 / 405 / 410
  server-error 5xx (the route may fail before or after its auth check: review)
  unreachable  no HTTP answer
  CLOSED-PUBLIC a route marked public that did not answer 2xx (information)

Exit codes: 0 no unexpected open route, 1 at least one OPEN route,
2 usage error or the confirmation flag is missing.

Python 3.8+, standard library only.
"""

import argparse
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

WARNING = (
    "WARNING: run this probe only against a system you own or are authorised "
    "to test. It sends unauthenticated %s requests to %s."
)
MAX_ROUTES = 500


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def parse_routes(lines):
    routes = []
    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        public = False
        if line.lower().startswith("public "):
            public, line = True, line[7:].strip()
        if not line.startswith("/") or line.startswith("//") or "://" in line:
            raise ValueError("route must be a path that starts with one '/': %r" % raw.strip())
        routes.append((line, public))
    return routes


def classify(status, public):
    if status is None:
        return "unreachable"
    if 200 <= status < 300:
        return "public-ok" if public else "OPEN"
    if public:
        return "CLOSED-PUBLIC"
    if status in (401, 403):
        return "protected"
    if 300 <= status < 400:
        return "redirect"
    if status in (404, 405, 410):
        return "not-found"
    if status >= 500:
        return "server-error"
    return "other"


def probe(base, path, method, timeout, opener):
    url = base.rstrip("/") + path
    req = urllib.request.Request(url, method=method, headers={
        "User-Agent": "app-shield-probe/0.1 (owner self-test)",
        "Accept": "application/json, */*;q=0.5",
    })
    info = {"route": path, "method": method, "status": None, "bytes": None,
            "content_type": None, "location": None, "error": None}
    try:
        resp = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as exc:
        resp = exc
    except Exception as exc:  # network error, TLS error, timeout
        info["error"] = type(exc).__name__
        return info
    try:
        info["status"] = resp.getcode()
        info["content_type"] = (resp.headers.get("Content-Type") or "").split(";")[0] or None
        loc = resp.headers.get("Location")
        if loc:
            parts = urllib.parse.urlsplit(loc)
            info["location"] = (parts.netloc or "") + parts.path  # no query string
        if method != "HEAD":
            info["bytes"] = len(resp.read(65536))  # size only; the body is never printed
    finally:
        try:
            resp.close()
        except Exception:
            pass
    return info


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="probe_open_routes.py",
        description="Check which routes of YOUR OWN API answer without credentials. "
                    "Read-only: GET, HEAD or OPTIONS.")
    p.add_argument("--base-url", required=True, help="base URL of a system you own, e.g. http://127.0.0.1:8081")
    p.add_argument("--routes-file", help="file with one path per line")
    p.add_argument("--route", action="append", default=[], help="a path (repeatable)")
    p.add_argument("--method", choices=["GET", "HEAD", "OPTIONS"], default="GET")
    p.add_argument("--i-own-this-system", action="store_true",
                   help="required: confirms you own the target or are authorised to test it")
    p.add_argument("--timeout", type=float, default=8.0)
    p.add_argument("--delay", type=float, default=0.2, help="seconds between requests (default 0.2)")
    p.add_argument("--json", action="store_true")
    opts = p.parse_args(argv)

    parts = urllib.parse.urlsplit(opts.base_url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        print("error: --base-url must be an http(s) URL", file=sys.stderr)
        return 2
    if parts.username or parts.password:
        print("error: do not put credentials in --base-url; this probe is unauthenticated", file=sys.stderr)
        return 2
    print(WARNING % (opts.method, parts.netloc), file=sys.stderr)
    if not opts.i_own_this_system:
        print("refused: pass --i-own-this-system to confirm you own or may test this target.", file=sys.stderr)
        return 2

    lines = list(opts.route)
    if opts.routes_file:
        try:
            with open(opts.routes_file, "r", encoding="utf-8") as fh:
                lines += fh.read().splitlines()
        except OSError as exc:
            print("error: cannot read routes file: %s" % exc, file=sys.stderr)
            return 2
    try:
        routes = parse_routes(lines)
    except ValueError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    if not routes:
        print("error: no routes given (--route or --routes-file)", file=sys.stderr)
        return 2
    if len(routes) > MAX_ROUTES:
        print("error: more than %d routes; split the list" % MAX_ROUTES, file=sys.stderr)
        return 2

    opener = urllib.request.build_opener(NoRedirect())
    results = []
    for k, (path, public) in enumerate(routes):
        if k:
            time.sleep(max(0.0, opts.delay))
        info = probe(opts.base_url, path, opts.method, opts.timeout, opener)
        info["expected_public"] = public
        info["result"] = classify(info["status"], public)
        results.append(info)

    open_routes = [r for r in results if r["result"] == "OPEN"]
    reachable = [r for r in results if r["status"] is not None]
    if opts.json:
        json.dump({"tool": "app-shield-probe", "base_url": opts.base_url, "method": opts.method,
                   "summary": {"routes": len(results), "open": len(open_routes),
                               "reachable": len(reachable)},
                   "results": results}, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for r in results:
            status = r["status"] if r["status"] is not None else (r["error"] or "-")
            extra = ""
            if r["location"]:
                extra = " -> " + r["location"]
            elif r["bytes"] is not None and r["result"] in ("OPEN", "public-ok"):
                extra = " (%s, %d bytes)" % (r["content_type"] or "?", r["bytes"])
            print("%-13s %-7s %-5s %s%s" % (r["result"], r["method"], status, r["route"], extra))
        print("\n%d routes, %d answered, %d OPEN without credentials." %
              (len(results), len(reachable), len(open_routes)))
        if not reachable:
            print("No route answered at all. This run proves nothing: check the base URL.")
        elif not open_routes:
            print("No open route in this list. This covers %s only, and only the routes listed." % opts.method)
    if not reachable:
        return 2
    return 1 if open_routes else 0


if __name__ == "__main__":
    sys.exit(main())
