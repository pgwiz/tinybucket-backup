#!/usr/bin/env python3
"""Rotate a TinyBucket scoped bucket key (server-side rotation).

Flow (TinyBucket server API):
  1. POST /api/keys/<id>/flag    {"flagged": true}   (admin)
  2. POST /api/keys/<id>/rotate                      (admin, flagged keys only)

Rotation is immediate: the old secret stops working the moment rotate
succeeds and the key generation increments. There is no overlap window,
so clients must be given the new credentials straight away (see
docs/ROTATION.md for the safe-swap flow in the app).

The admin key is read from the ADMIN_KEY environment variable only and
is never printed. The new secret is written to the --out file with mode
0600 and is never printed to stdout/stderr.

Usage:
  ADMIN_KEY=... python3 scripts/rotate-scoped-key.py \
      --endpoint https://bucket.pgwiz.cloud \
      --key-id tb_xxxxxxxxxxxxxxxx \
      --bucket backup-test \
      --out ~/tinybucket-backup-rotated-credentials.txt

Exit codes: 0 rotated, 1 error (old credentials may still be valid if
the failure happened before/during rotate; re-check before retrying).
"""
import argparse
import json
import os
import sys
import urllib.error
import urllib.request


def call(endpoint, admin_key, method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        endpoint.rstrip("/") + path,
        data=data,
        method=method,
        headers={
            "Authorization": "Bearer " + admin_key,
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode()
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {}
        # Only surface the server's error message, never request data.
        msg = parsed.get("error") or parsed.get("message") or raw[:200]
        raise SystemExit(f"error: {method} {path} -> HTTP {e.code}: {msg}")


def pick(d, *names):
    for n in names:
        if isinstance(d, dict) and d.get(n):
            return d[n]
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--endpoint", required=True, help="e.g. https://bucket.pgwiz.cloud")
    ap.add_argument("--key-id", required=True, help="scoped key id, e.g. tb_...")
    ap.add_argument("--bucket", default="", help="bucket the key is scoped to (recorded in output)")
    ap.add_argument("--region", default="us-east-1")
    ap.add_argument("--out", required=True, help="file to write new credentials to (mode 0600)")
    args = ap.parse_args()

    admin_key = os.environ.get("ADMIN_KEY", "")
    if not admin_key:
        raise SystemExit("error: ADMIN_KEY environment variable is not set")

    # 1. Flag the key (required before rotate; also marks it compromised/
    #    due-for-rotation in the server audit log).
    status, _ = call(args.endpoint, admin_key, "POST",
                     f"/api/keys/{args.key_id}/flag", {"flagged": True})
    print(f"flagged {args.key_id}: HTTP {status}")

    # 2. Rotate. Old secret dies instantly on success.
    status, resp = call(args.endpoint, admin_key, "POST",
                        f"/api/keys/{args.key_id}/rotate", {})
    inner = resp.get("key") if isinstance(resp.get("key"), dict) else resp
    access = pick(inner, "access_key", "access_key_id", "id", "key_id") or args.key_id
    secret = pick(inner, "secret_key", "secret", "secret_access_key")
    if not secret:
        raise SystemExit(
            "error: rotate succeeded but response had no secret field "
            f"(fields: {sorted(inner.keys()) if isinstance(inner, dict) else type(inner)}); "
            "old secret is dead - mint a fresh scoped key instead"
        )
    generation = inner.get("generation", "?")
    bucket = inner.get("bucket") or args.bucket

    out_path = os.path.expanduser(args.out)
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("TinyBucket scoped credentials (rotated)\n")
        f.write(f"endpoint: {args.endpoint}\n")
        f.write(f"bucket: {bucket}\n")
        f.write(f"region: {args.region}\n")
        f.write(f"access_key: {access}\n")
        f.write(f"secret_key: {secret}\n")
        f.write(f"key_id: {args.key_id}\n")
        f.write(f"generation: {generation}\n")
    os.chmod(out_path, 0o600)
    print(f"rotated {args.key_id}: HTTP {status}, generation {generation}")
    print(f"new credentials written to {out_path} (mode 0600, secret not printed)")
    print("old secret is now invalid - update clients immediately")


if __name__ == "__main__":
    main()
