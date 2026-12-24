#!/usr/bin/env python3
"""Poll https://security.apple.com/api/items and report any change.

Status changes and session expiry also trigger a macOS desktop notification.

Usage:
    asp.py --myacinfo 'DAWTKN...' --session 'FGHT...'

Pass --list to print every entry, most recent submission first, and exit
instead of polling.

Cookies can also come from the MYACINFO and ASP_SESSION environment
variables, which keeps them out of the process list.

Exit codes: 0 = interrupted or listed, 1 = fetch failed (--list),
2 = bad arguments or session expired.
"""
import argparse
import json
import os
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from http.cookies import CookieError, SimpleCookie

URL = "https://security.apple.com/api/items"
SYSTEM_CA_FILE = "/etc/ssl/cert.pem"
ID_KEYS = ("id", "uuid", "itemId", "identifier")
MISSING = object()
STATUS_FIELDS = {"state": "Status", "bounty_state": "Bounty", "closed": "Closed"}
NOTIFY_SCRIPT = """on run argv
    display notification (item 1 of argv) with title "Apple Security" subtitle (item 2 of argv)
end run"""

# Labels from the web app's code: {item type: {state: label}}
STATES = {
    0: {0: "Received", 2: "Reviewing", 3: "Reproduced", 4: "Need more info",
        5: "Closed: expected behavior", 6: "In progress: fix planned",
        7: "Addressed: service update", 8: "In progress: fixed in some releases",
        9: "Addressed: fixed in all planned releases", 10: "Duplicate",
        11: "Closed: no security issue identified", 12: "Closed: review finished",
        13: "Closed: completed", 14: "Closed: feedback referral", 15: "Closed", 16: "Closed",
        17: "Possible duplicate of another report", 18: "Possible duplicate of internal finding",
        19: "First external duplicate of internal finding", 20: "Duplicate of internal finding",
        21: "Duplicate of another report", 22: "Duplicate: fix available"},
    1: {0: "Received", 1: "Reviewed: not approved", 2: "Approved", 3: "Approved"},
    2: {2: "Received", 3: "Declined", 4: "Approved"},
}
BOUNTY_STATES = {0: "Pending review", 1: "Reviewing", 2: "Awarded", 3: "Paid", 4: "Ineligible"}


class AuthError(Exception):
    """The cookies were rejected."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects: they mean a login page, and would leak cookies."""

    def redirect_request(self, *args, **kwargs):
        return None


def tls_context():
    """Verify certificates, using the macOS CA file if Python has none.

    python.org builds ship without CAs until "Install Certificates" is run.
    """
    context = ssl.create_default_context()
    if not context.get_ca_certs() and os.path.exists(SYSTEM_CA_FILE):
        context.load_verify_locations(SYSTEM_CA_FILE)
    return context


OPENER = urllib.request.build_opener(
    NoRedirect, urllib.request.HTTPSHandler(context=tls_context()))


def log(message, stream=sys.stdout):
    clear = "\r\033[K" if stream.isatty() else ""  # erase the status line
    print(f"{clear}[{datetime.now():%Y-%m-%d %H:%M:%S}] {message}", file=stream, flush=True)


def status(message):
    """Show a status line that the next message overwrites (terminal only)."""
    if sys.stdout.isatty():
        print(f"\r\033[K[{datetime.now():%Y-%m-%d %H:%M:%S}] {message}", end="", flush=True)


def summarize(data):
    """Describe the shape of a response without printing its contents."""
    if isinstance(data, list):
        return f"{len(data)} item(s)"
    if isinstance(data, dict):
        return ", ".join(f"{k}: {len(v)} item(s)" if isinstance(v, list) else k
                         for k, v in data.items()) or "empty object"
    return type(data).__name__


def fetch(cookies):
    """Return the decoded JSON; update cookies in place if the server rotates them."""
    request = urllib.request.Request(URL, headers={
        "Accept": "application/json",
        "Cookie": "; ".join(f"{k}={v}" for k, v in cookies.items()),
    })
    try:
        with OPENER.open(request, timeout=30) as response:
            body = response.read()
            set_cookies = response.headers.get_all("Set-Cookie") or []
    except urllib.error.HTTPError as e:
        if e.code in (401, 403) or 300 <= e.code < 400:
            raise AuthError(f"HTTP {e.code}") from None
        raise

    for header in set_cookies:
        try:
            parsed = SimpleCookie(header)
        except CookieError:
            continue
        for name, morsel in parsed.items():
            if name in cookies and morsel.value:
                cookies[name] = morsel.value
    return json.loads(body)


def index_by_id(items):
    """Return {id: item} if every item has a unique ID, else None."""
    if not all(isinstance(i, dict) for i in items):
        return None
    for key in ID_KEYS:
        ids = [i.get(key) for i in items]
        if all(isinstance(i, (str, int)) for i in ids) and len(set(ids)) == len(ids):
            return dict(zip(ids, items))
    return None


def show(value):
    return json.dumps(value, sort_keys=True)


def labels_for(key, item):
    """Return {code: label} for a field of an item, or {} if it has none."""
    if key == "bounty_state":
        return BOUNTY_STATES
    if key == "dupe_confirmed_state":
        return STATES[0]
    if key == "state" and isinstance(item.get("type"), int):
        return STATES.get(item["type"], {})
    return {}


def join(path, key):
    """Append a dict key to a path, leaving the root ($-free) uncluttered."""
    return str(key) if not path else f"{path}.{key}"


def fmt(value, labels=None):
    """Render a scalar as text, naming a known integer code (e.g. 2 (Reviewing))."""
    label = labels.get(value) if labels and isinstance(value, int) else None
    return f"{show(value)} ({label})" if label else show(value)


def render(value, indent=1):
    """Yield indented lines describing a value; dicts and lists expand one per line."""
    pad = "  " * indent
    if isinstance(value, dict) and value:
        for key in sorted(value):
            child = value[key]
            if isinstance(child, (dict, list)) and child:
                yield f"{pad}{key}:"
                yield from render(child, indent + 1)
            else:
                yield f"{pad}{key}: {fmt(child, labels_for(key, value))}"
    elif isinstance(value, list) and value:
        for child in value:
            if isinstance(child, (dict, list)) and child:
                yield f"{pad}-"
                yield from render(child, indent + 1)
            else:
                yield f"{pad}- {fmt(child)}"
    else:
        yield f"{pad}{fmt(value)}"


def change(sign, path, value, labels=None):
    """Format an added (+) or removed (-) value: inline if scalar, else a block."""
    if isinstance(value, (dict, list)) and value:
        return "\n".join([f"{sign} {path}:", *render(value)])
    return f"{sign} {path}: {fmt(value, labels)}"


def diff(old, new, path="", labels=None):
    """Yield one entry per difference; an entry may span several lines. List order is ignored."""
    if old is MISSING:
        yield change("+", path, new, labels)
    elif new is MISSING:
        yield change("-", path, old, labels)
    elif isinstance(old, dict) and isinstance(new, dict):
        for key in sorted(old.keys() | new.keys()):
            yield from diff(old.get(key, MISSING), new.get(key, MISSING),
                            join(path, key), labels_for(key, new))
    elif isinstance(old, list) and isinstance(new, list):
        # Match items by ID so an insertion doesn't look like everything changed.
        a, b = index_by_id(old), index_by_id(new)
        if a is not None and b is not None:
            for key in list(a) + [k for k in b if k not in a]:
                item = b[key] if key in b else a[key]  # the matched item, old or new
                title = item.get("title") if isinstance(item, dict) else None
                seg = f"{key} · {title}" if title else key
                yield from diff(a.get(key, MISSING), b.get(key, MISSING), f"{path}[{seg}]")
        else:
            extra = list(new)
            for item in old:
                if item in extra:  # dicts compare by value, order-independent
                    extra.remove(item)
                else:
                    yield change("-", f"{path}[]", item)
            for item in extra:
                yield change("+", f"{path}[]", item)
    elif show(old) != show(new):
        yield f"~ {path}: {fmt(old, labels)} → {fmt(new, labels)}"


def status_changes(old, new):
    """Yield (item title, message) for each known item whose status changed."""
    old_items, new_items = (
        index_by_id(d.get("items") or []) or {} if isinstance(d, dict) else {} for d in (old, new))
    for key, item in new_items.items():
        before = old_items.get(key)
        if before is None:
            continue
        parts = []
        for field, name in STATUS_FIELDS.items():
            a, b = before.get(field), item.get(field)
            if a != b:
                a, b = (labels_for(field, i).get(v, "none" if v is None else show(v))
                        for i, v in ((before, a), (item, b)))
                parts.append(f"{name}: {a} → {b}")
        if parts:
            yield str(item.get("title") or key), "; ".join(parts)


def submitted_at(item):
    """Return the item's submission time as a sortable float, earliest if unknown."""
    created = item.get("created") if isinstance(item, dict) else None
    if isinstance(created, str):
        try:
            return datetime.fromisoformat(created).timestamp()
        except ValueError:
            pass
    return float("-inf")


def list_entries(data):
    """Print every item on one line, most recent submission first."""
    items = data.get("items") if isinstance(data, dict) else None
    if not items:
        print("No entries.")
        return
    rows = []
    for item in sorted(items, key=submitted_at, reverse=True):
        when = str(item.get("created") or "")[:10] or "?"
        ident = str(item.get("id") or "")
        label = labels_for("state", item).get(item.get("state")) or show(item.get("state"))
        title = str(item.get("title") or "")
        rows.append((when, ident, label, title))
    id_width = max(len(ident) for _, ident, _, _ in rows)
    width = max(len(label) for _, _, label, _ in rows)
    for when, ident, label, title in rows:
        print(f"{when}  {ident:<{id_width}}  {label:<{width}}  {title}")


def notify(title, message):
    """Show a macOS notification; a failure is logged but never stops polling."""
    try:
        # Text is passed as arguments, so it can't be interpreted as AppleScript.
        subprocess.run(["/usr/bin/osascript", "-e", NOTIFY_SCRIPT, message, title],
                       check=True, capture_output=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as e:
        log(f"Notification failed: {e}", sys.stderr)


def load_state(path):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return MISSING


def save_state(path, data):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path)


def main():
    parser = argparse.ArgumentParser(description="Report changes in security.apple.com/api/items")
    parser.add_argument("--myacinfo", default=os.environ.get("MYACINFO"),
                        help="myacinfo cookie (default: $MYACINFO)")
    parser.add_argument("--session", default=os.environ.get("ASP_SESSION"),
                        help="session cookie (default: $ASP_SESSION)")
    parser.add_argument("--interval", type=float, default=60, help="seconds between polls (default: 60)")
    parser.add_argument("--state", metavar="FILE",
                        help="save the last response here, to detect changes across restarts")
    parser.add_argument("--list", action="store_true",
                        help="print every entry, most recent submission first, then exit")
    args = parser.parse_args()
    if not args.myacinfo or not args.session:
        parser.error("both myacinfo and session are required")
    if args.interval <= 0:
        parser.error("--interval must be positive")

    cookies = {"myacinfo": args.myacinfo, "session": args.session}

    if args.list:
        try:
            list_entries(fetch(cookies))
        except AuthError as e:
            log(f"Session expired or rejected ({e}). Log in again with new cookies.", sys.stderr)
            return 2
        except (OSError, ValueError) as e:  # network/HTTP errors, invalid JSON
            log(f"Fetch failed: {e}", sys.stderr)
            return 1
        return 0

    previous = load_state(args.state) if args.state else MISSING

    while True:
        try:
            current = fetch(cookies)
        except AuthError as e:
            log(f"Session expired or rejected ({e}). Log in again and restart with new cookies.", sys.stderr)
            notify("Session expired", "Polling stopped. Log in again and restart with new cookies.")
            return 2
        except (OSError, ValueError) as e:  # network/HTTP errors, invalid JSON
            log(f"Poll failed, will retry: {e}", sys.stderr)
        else:
            if previous is MISSING:
                log(f"Baseline recorded ({summarize(current)}), watching for changes.")
            else:
                changes = list(diff(previous, current))
                if changes:
                    log(f"{len(changes)} change(s):")
                    for entry in changes:
                        for line in entry.splitlines():
                            print(f"  {line}", flush=True)
                    for title, message in status_changes(previous, current):
                        notify(title, message)
                else:
                    status("Last poll OK, no change.")
            if args.state and (previous is MISSING or show(previous) != show(current)):
                save_state(args.state, current)
            previous = current
        time.sleep(args.interval)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        pass
