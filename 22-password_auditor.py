#!/usr/bin/env python3
"""passaudit: password strength and breach-exposure auditor.

For educational and defensive use only. Audit passwords you own or are
authorised to test. Nothing is stored, logged or sent anywhere except the
five-character SHA-1 prefix used by the Pwned Passwords k-anonymity API.

Usage:
    python3 password_auditor.py                 # interactive prompt
    python3 password_auditor.py --check         # read one password from stdin
    python3 password_auditor.py --check --json  # machine-readable report
    python3 password_auditor.py --serve         # local web interface
    python3 password_auditor.py --check --offline
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import strength
import ui

MAX_BODY = 8192


def print_report(report, as_json=False):
    if as_json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return
    bar = "#" * (report["score"] + 1) + "." * (4 - report["score"])
    print()
    print(f"  strength   {report['label'].upper():<12} [{bar}]")
    print(f"  entropy    {report['entropy_bits']} bits")
    print(f"  guesses    {report['guesses']:.3g}")
    print(f"  length     {report['password_length']} characters, {report['charset_size']} possible symbols")
    breach = report["breach"]
    if breach["count"]:
        print(f"  breach     FOUND {breach['count']:,} times in known breaches")
    elif breach["checked"]:
        print("  breach     not found in known breaches")
    else:
        print(f"  breach     not checked ({breach['error']})")
    if report["findings"]:
        print("\n  what weakens it")
        for item in report["findings"]:
            print(f"    - {item}")
    print("\n  time to crack")
    for name, value in report["crack_times"].items():
        print(f"    {name:<34} {value}")
    if report["suggestions"]:
        print("\n  what to do instead")
        for item in report["suggestions"]:
            print(f"    - {item}")
    print()


class Handler(BaseHTTPRequestHandler):
    server_version = "passaudit"

    def _send(self, status, body, content_type="text/html; charset=utf-8"):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send(200, ui.PAGE)
        else:
            self._send(404, "not found", "text/plain; charset=utf-8")

    def do_POST(self):
        if self.path != "/api/audit":
            self._send(404, "not found", "text/plain; charset=utf-8")
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY:
            self._send(400, json.dumps({"error": "bad request"}), "application/json")
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            password = payload.get("password", "")
            if not isinstance(password, str):
                raise ValueError("password must be a string")
        except (ValueError, UnicodeDecodeError):
            self._send(400, json.dumps({"error": "bad request"}), "application/json")
            return
        report = strength.audit(password, check_breach=not self.server.offline)
        self._send(200, json.dumps(report), "application/json")

    def log_message(self, fmt, *args):
        # Never log the request body or the password.
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))


def serve(host, port, offline):
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.offline = offline
    print(f"passaudit web interface: http://{host}:{port}  (Ctrl+C to stop)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        httpd.server_close()


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Password strength and breach-exposure auditor. Educational and defensive use only.")
    parser.add_argument("--check", action="store_true", help="read one password from stdin")
    parser.add_argument("--json", action="store_true", help="print a JSON report")
    parser.add_argument("--offline", action="store_true", help="skip the breach lookup")
    parser.add_argument("--serve", action="store_true", help="start the local web interface")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)

    if args.serve:
        serve(args.host, args.port, args.offline)
        return 0

    if args.check:
        password = sys.stdin.readline().rstrip("\n")
    else:
        password = getpass.getpass("Password to audit (input is hidden): ")

    report = strength.audit(password, check_breach=not args.offline)
    print_report(report, as_json=args.json)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
