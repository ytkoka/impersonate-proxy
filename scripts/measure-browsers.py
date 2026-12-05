#!/usr/bin/env python3
"""Re-measure the real browsers and compare them with what the proxy sends.

For each browser installed on this Mac (Chrome, Edge, Safari) the script

  1. loads https://tls.peet.ws/api/all in the real browser (Chromium browsers
     headless with --dump-dom, Safari through AppleScript),
  2. sends the same request headers through a freshly built proxy using the
     matching TLS preset and user_agent "auto",
  3. compares the two: browser version (against browser/browser.go), JA4,
     peetprint, HTTP/2 fingerprint, request header order and values.

It exits 1 if anything differs, so a browser update that changed the
fingerprint shows up as a failure. Then update the preset's layers and
browser/browser.go together (see that file).

Firefox is not measured: it has no way to dump a page from the command line.

Usage: python3 -I scripts/measure-browsers.py [--browsers chrome,safari]
       (or: make measure)
Safari needs permission to be automated by the terminal app (macOS asks once).
"""

import argparse
import html
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

URL = "https://tls.peet.ws/api/all"
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CHROMIUM = {
    "chrome": "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "edge": "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
}
SAFARI_APP = "/Applications/Safari.app"

# Header values that depend on this machine rather than on the browser build.
LOCALE_HEADERS = {"accept-language"}
PLATFORM_HEADERS = {"user-agent", "sec-ch-ua-platform"}


# ---------------------------------------------------------------- measuring

def parse_peet(text):
    """Return the tls.peet.ws JSON from a raw body or a page that wraps it."""
    m = re.search(r"<pre[^>]*>(.*)</pre>", text, re.S)
    return json.loads(html.unescape(m.group(1)) if m else text)


def measure_chromium(binary, tmp):
    version = subprocess.run([binary, "--version"], capture_output=True, text=True,
                             check=True).stdout.split()[-1]
    profile = tempfile.mkdtemp(dir=tmp, prefix="profile-")
    out = subprocess.run(
        [binary, "--headless=new", f"--user-data-dir={profile}", "--no-first-run",
         "--disable-gpu", "--dump-dom", URL],
        capture_output=True, text=True, timeout=90)
    if not out.stdout.strip():
        raise RuntimeError(f"no page from {binary}: {out.stderr.strip()[-300:]}")
    return version, parse_peet(out.stdout)


def osascript(script):
    return subprocess.run(["osascript", "-e", script], capture_output=True, text=True)


def measure_safari():
    version = subprocess.run(
        ["defaults", "read", f"{SAFARI_APP}/Contents/Info", "CFBundleShortVersionString"],
        capture_output=True, text=True, check=True).stdout.strip()
    subprocess.run(["open", "-a", "Safari", URL], check=True)
    deadline = time.time() + 45
    data, err = None, ""
    while time.time() < deadline and data is None:
        time.sleep(2)
        r = osascript('tell application "Safari" to get source of front document')
        if r.returncode != 0:
            err = r.stderr.strip()
            continue
        try:
            d = parse_peet(r.stdout)
            if "http2" in d or "tls" in d:
                data = d
        except (ValueError, AttributeError):
            pass
    if data is None:
        raise RuntimeError("could not read the page from Safari" + (f": {err}" if err else
                           " (allow the terminal to control Safari when macOS asks)"))
    # Close the tab the script opened.
    osascript('tell application "Safari" to if (URL of current tab of front window) '
              f'starts with "{URL}" then close current tab of front window')
    return version, data


# ------------------------------------------------------------ the proxy side

def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Proxy:
    """A proxy built from this checkout, on loopback ports of its own."""

    def __init__(self, tmp):
        self.tmp = tmp
        self.bin = os.path.join(tmp, "impersonate-proxy")
        subprocess.run(["go", "build", "-o", self.bin, "."], cwd=REPO, check=True)
        self.port, self.mgmt = free_port(), free_port()
        self.ca = os.path.join(tmp, "ca.crt")
        cfg = os.path.join(tmp, "config.yaml")
        with open(cfg, "w") as f:
            f.write(f'listen: "127.0.0.1:{self.port}"\n'
                    f'mgmt_listen: "127.0.0.1:{self.mgmt}"\n'
                    f'ca_cert: "{self.ca}"\nca_key: "{os.path.join(tmp, "ca.key")}"\n'
                    'tls:\n  preset: "chrome"\n'
                    'http:\n  user_agent: "auto"\n'
                    'http2:\n  enabled: true\n')
        self.log = open(os.path.join(tmp, "proxy.log"), "w")
        self.proc = subprocess.Popen([self.bin, "-config", cfg], stdout=self.log,
                                     stderr=subprocess.STDOUT)
        for _ in range(50):
            if os.path.exists(self.ca):
                try:
                    self.config()
                    return
                except OSError:
                    pass
            time.sleep(0.1)
        raise RuntimeError("proxy did not start; see " + self.log.name)

    def api(self, body=None):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.mgmt}/api/config",
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json"},
            method="POST" if body is not None else "GET")
        with urllib.request.urlopen(req, timeout=5) as r:
            body = r.read()
        return json.loads(body) if body.strip() else None

    def config(self):
        return self.api()

    def set_preset(self, preset):
        self.api({"tls_preset": preset})

    def fetch(self, headers):
        args = ["curl", "-s", "--max-time", "30", "--proxy", f"http://127.0.0.1:{self.port}",
                "--cacert", self.ca]
        for name, value in headers:
            args += ["-H", f"{name}: {value}"]
        out = subprocess.run(args + [URL], capture_output=True, text=True, check=True)
        return parse_peet(out.stdout)

    def close(self):
        self.proc.terminate()
        self.proc.wait(timeout=10)
        self.log.close()


# ----------------------------------------------------------------- comparing

def request_headers(peet):
    """The regular request headers, in wire order, as (name, value)."""
    for f in peet.get("http2", {}).get("sent_frames", []):
        if f.get("frame_type") == "HEADERS":
            out = []
            for h in f["headers"]:
                if h.startswith(":"):
                    continue
                name, _, value = h.partition(": ")
                out.append((name.lower(), value))
            return out
    raise RuntimeError("no HTTP/2 HEADERS frame in the response (did HTTP/2 get used?)")


def normalize_ua(ua):
    return ua.replace("HeadlessChrome/", "Chrome/")


class Report:
    def __init__(self):
        self.diffs = 0

    def line(self, status, item, detail=""):
        if status == "DIFF":
            self.diffs += 1
        print(f"  {status:<5} {item}" + (f": {detail}" if detail else ""))

    def same(self, item, real, proxied, note_only=False):
        if real == proxied:
            self.line("OK", item, str(real))
        else:
            self.line("NOTE" if note_only else "DIFF", item,
                      f"\n          browser {real}\n          proxy   {proxied}")


def compare(rep, name, real_version, real, proxied, profile):
    print(f"\n== {name}: browser {real_version}, profile {profile['browser']} "
          f"{profile['version']} ({profile['platform']}, TLS {profile['tls']['kind']})")

    want = profile["version"]
    if real_version.split(".")[0] != want.split(".")[0]:
        rep.line("DIFF", "version", f"browser {real_version}, browser/browser.go {want}")
    elif real_version != want:
        rep.line("NOTE", "version", f"browser {real_version}, browser/browser.go {want} "
                                    "(same major; update the profile if the rest differs)")
    else:
        rep.line("OK", "version", want)

    rep.same("JA4", real["tls"]["ja4"], proxied["tls"]["ja4"])
    rep.same("peetprint", real["tls"]["peetprint_hash"], proxied["tls"]["peetprint_hash"])
    rep.same("HTTP/2", real["http2"]["akamai_fingerprint"], proxied["http2"]["akamai_fingerprint"])

    rh, ph = request_headers(real), request_headers(proxied)
    rep.same("header order", [n for n, _ in rh], [n for n, _ in ph])
    other_platform = profile["platform"] != host_platform()
    pv = dict(ph)
    before = rep.diffs
    for n, v in rh:
        got = pv.get(n)
        if n == "user-agent":
            v = normalize_ua(v)
        note = n in LOCALE_HEADERS or (other_platform and n in PLATFORM_HEADERS)
        if got != v:
            rep.same(n, v, got, note_only=note)
    if rep.diffs == before:
        rep.line("OK", "header values", "every header the browser sent")


def host_platform():
    return {"Darwin": "macOS", "Windows": "Windows", "Linux": "Linux"}.get(platform.system(), "")


# ---------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--browsers", default="chrome,edge,safari",
                    help="comma-separated: chrome, edge, safari (default: all installed)")
    args = ap.parse_args()
    wanted = [b.strip() for b in args.browsers.split(",") if b.strip()]

    if platform.system() != "Darwin":
        sys.exit("measure-browsers runs on macOS (it drives the installed browsers)")
    for tool in ("go", "curl"):
        if not shutil.which(tool):
            sys.exit(f"{tool} not found")

    targets = []
    for b in wanted:
        if b in CHROMIUM:
            if os.path.exists(CHROMIUM[b]):
                targets.append(b)
            else:
                print(f"skip {b}: not installed")
        elif b == "safari":
            targets.append(b) if os.path.exists(SAFARI_APP) else print("skip safari: not installed")
        elif b == "firefox":
            print("skip firefox: cannot be measured from the command line")
        else:
            sys.exit(f"unknown browser {b!r}")
    if not targets:
        sys.exit("nothing to measure")

    rep = Report()
    with tempfile.TemporaryDirectory(prefix="measure-browsers-") as tmp:
        proxy = Proxy(tmp)
        try:
            for b in targets:
                print(f"\nmeasuring {b} …", flush=True)
                try:
                    version, real = (measure_safari() if b == "safari"
                                     else measure_chromium(CHROMIUM[b], tmp))
                    proxy.set_preset(b)
                    profile = proxy.config()["browser_profile"]
                    proxied = proxy.fetch(request_headers(real))
                except Exception as e:  # report and go on to the next browser
                    rep.line("DIFF", b, f"could not measure: {e}")
                    continue
                compare(rep, b, version, real, proxied, profile)
        finally:
            proxy.close()

    print()
    if rep.diffs:
        print(f"{rep.diffs} difference(s): update the preset's layers and browser/browser.go.")
        sys.exit(1)
    print("The proxy matches every browser measured.")


if __name__ == "__main__":
    main()
