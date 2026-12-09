#!/usr/bin/env python3
"""Check, apply, or roll back the staging host's TCP port reservations."""
import argparse
import fcntl
import json
import os
import re
import sys
from pathlib import Path

KEY = Path("/proc/sys/net/ipv4/ip_local_reserved_ports")
CONFIG = Path("/etc/sysctl.d/99-z-gost-reserved-ports.conf")
REQUIRED = set(range(49100, 49104))


def ports(value):
    result = set()
    for item in value.split(",") if value else ():
        if not re.fullmatch(r"[0-9]+(?:-[0-9]+)?", item):
            raise ValueError("invalid port list")
        ends = list(map(int, item.split("-")))
        if not 1 <= ends[0] <= ends[-1] <= 65535:
            raise ValueError("invalid port range")
        result.update(range(ends[0], ends[-1] + 1))
    return result


def current():
    # Read the complete bitmap at offset zero. A second procfs read returns EOF.
    with KEY.open("rb", buffering=0) as handle:
        return handle.read(512 * 1024).decode("ascii").strip()


def write_checked(value):
    expected = ports(value)
    data = memoryview((value + "\n").encode("ascii"))
    with KEY.open("wb", buffering=0) as handle:
        while data:
            count = handle.write(data)
            if not count:
                raise OSError("short sysctl write made no progress")
            data = data[count:]
    if ports(current()) != expected:
        raise OSError("reserved port readback differs from requested set")


def configured(path):
    values = re.findall(r"^[ \t]*-?net[./]ipv4[./]ip_local_reserved_ports[ \t]*=(.*)$",
                        path.read_text(), re.MULTILINE)
    value = values[-1].strip() if values else ""
    if not REQUIRED <= ports(value):
        raise ValueError("last assignment in config must reserve 49100-49103")
    return value


def boot_id():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def run(args):
    before = current()
    live = ports(before)
    if args.restore:
        record = json.loads(args.restore.read_text())
        previous, applied = ports(record["before"]), ports(record["applied"])
        if record["boot"] != boot_id():
            raise ValueError("backup belongs to a different host or boot")
        if live == previous:
            return 0
        if live != applied:
            raise ValueError("live ports changed since application, review the backup before restoring")
        write_checked(record["before"])
        print(f"Restored {len(previous)} reserved ports")
        return 0

    target = configured(args.config)
    desired = ports(target)
    print(f"Live {len(live)}, configured {len(desired)}, missing {len(desired-live)}, live-only {len(live-desired)}")
    if live == desired:
        return 0
    if not args.apply:
        return 1
    if live - desired:
        raise ValueError("config would remove live reservations, reconcile it before applying")
    backup = {"boot": boot_id(),
              "before": before, "applied": target}
    with open(args.backup, "x", opener=lambda path, flags: os.open(path, flags, 0o600)) as handle:
        json.dump(backup, handle)
        handle.flush()
        os.fsync(handle.fileno())
    if ports(current()) != live or configured(args.config) != target:
        raise ValueError("live value or config changed during preparation")
    try:
        write_checked(target)
    except (OSError, KeyboardInterrupt):
        write_checked(before)
        raise
    print(f"Verified all {len(desired)} ports, including 49100-49103. Backup: {args.backup}")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="compare live and configured ports (default)")
    mode.add_argument("--apply", action="store_true", help="apply configured reservations to this Linux host")
    mode.add_argument("--restore", type=Path, metavar="BACKUP", help="restore a verified application")
    parser.add_argument("--config", type=Path, default=CONFIG)
    parser.add_argument("--backup", type=Path, help="new backup path for --apply")
    args = parser.parse_args()
    if args.apply != bool(args.backup):
        parser.error("--apply and --backup must be used together")
    if not args.apply and not args.restore:
        return run(args)
    with open("/run/lock/codex2api-reserved-ports.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return run(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError) as error:
        sys.exit(str(error))
