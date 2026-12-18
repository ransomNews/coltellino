#!/usr/bin/env python3
# Author: eth (signorina37)
# Project: Coltellino by ransomNews — https://ransomnews.online
# Copyright (C) 2026 eth
# SPDX-License-Identifier: GPL-3.0-only
"""Remove known tracking query parameters without fetching the URL."""
import argparse
import json
import sys
from urllib.parse import unquote_plus, urlsplit

TRACKERS = {"fbclid", "gclid", "dclid", "msclkid", "ttclid", "twclid", "yclid",
            "igshid", "igsh", "mc_cid", "mc_eid", "_hsenc", "_hsmi", "mkt_tok",
            "vero_conv", "vero_id", "oly_anon_id", "oly_enc_id", "srsltid",
            "gbraid", "wbraid", "li_fat_id", "rdt_cid", "epik"}
SIGNED = {"signature", "sig", "hmac", "x-amz-signature", "x-goog-signature",
          "x-amz-credential", "x-goog-credential", "token", "access_token",
          "auth", "authkey", "key-pair-id", "policy", "expires", "se", "sp", "sv"}

def clean(url, extra=(), force=False):
    if "\\" in url or any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in url):
        raise ValueError("URL contains whitespace, backslash or control characters")
    parsed = urlsplit(url)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError("expected absolute HTTP(S) URL")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL contains embedded credentials")
    parsed.port  # validate explicit port
    base, sep, fragment = url.partition("#")
    prefix, qmark, query = base.partition("?")
    if not qmark:
        return {"url": url, "removed": [], "status": "unchanged"}
    fields = query.split("&")
    keys = [unquote_plus(f.split("=", 1)[0]).lower() for f in fields]
    if not force and any(k in SIGNED for k in keys):
        return {"url": url, "removed": [], "status": "possible_signed_url"}
    extras = {k.lower() for k in extra}
    keep, removed = [], []
    for field, key in zip(fields, keys):
        value = unquote_plus(field.partition("=")[2]).lower()
        if key.startswith("utm_") or key in TRACKERS or key in extras or (key == "source" and value in {"chatgpt", "chatgpt.com"}):
            removed.append(key)
        else:
            keep.append(field)
    if not removed:
        return {"url": url, "removed": [], "status": "unchanged"}
    updated = prefix + ("?" + "&".join(keep) if keep else "") + (sep + fragment if sep else "")
    return {"url": updated, "removed": removed, "status": "cleaned"}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("urls", nargs="*", help="quoted URLs; with none, read stdin one per line")
    p.add_argument("--remove", action="append", default=[], metavar="PARAM", help="additional exact parameter name")
    p.add_argument("--force", action="store_true", help="allow cleaning possible signed URLs (may break them)")
    p.add_argument("--json", action="store_true")
    a = p.parse_args()
    source = a.urls if a.urls else (line.rstrip("\r\n") for line in sys.stdin)
    output = []
    failed = False
    for i, raw in enumerate(source, 1):
        if not raw:
            continue
        try:
            item = clean(raw, a.remove, a.force)
        except ValueError as e:
            item = {"line": i, "status": "error", "message": str(e)}
            failed = True
        if a.json:
            output.append(item)
        elif item["status"] == "error":
            print(f"URL {i}: {item['message']}", file=sys.stderr)
        else:
            print(item["url"])
            if item["status"] == "possible_signed_url":
                print(f"URL {i}: possible signed URL preserved", file=sys.stderr)
    if a.json:
        print(json.dumps(output, indent=2, ensure_ascii=False))
    return 2 if failed else 0

if __name__ == "__main__":
    sys.exit(main())
