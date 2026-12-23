#!/usr/bin/python3
"""Install a mark-only policy rule before retiring identical old selectors.

Explicit priorities allow integration with other policy-routing services.
Disjoint mark selectors may share a priority, as parallel tunnels do.
Overlapping or unrecognised selectors at that priority are rejected.
"""
import argparse
from contextlib import ExitStack
import fcntl
import json
import os
from pathlib import Path
import subprocess


def number(value):
    return int(str(value), 0)


def plain_mark_rule(rule, allow_protocol=False):
    allowed = {"priority", "src", "dst", "fwmark", "fwmask", "table", "flags"}
    if allow_protocol:
        allowed.add("protocol")
    return (set(rule) <= allowed and rule.get("src", "all") == "all"
            and rule.get("dst", "all") == "all" and not rule.get("flags")
            and "fwmark" in rule and "table" in rule)


def install(family, priority, mark, mask, table, managed_rule=None):
    command = ["ip", family, "rule"]
    rules = json.loads(subprocess.check_output(["ip", family, "-j", "rule", "show"]))
    same = []
    for rule in rules:
        plain = plain_mark_rule(rule, allow_protocol=managed_rule is not None)
        rule_mark = number(rule.get("fwmark", 0))
        rule_mask = number(rule.get("fwmask", "0xffffffff"))
        identical = (plain and rule_mark == mark and rule_mask == mask
                     and str(rule["table"]) == str(table))
        if identical:
            same.append(rule)
        if rule.get("priority") != priority or identical:
            continue
        overlap = ((rule_mark ^ mark) & rule_mask & mask) == 0
        if not plain or overlap:
            raise SystemExit(f"Policy priority {priority} conflicts with {rule!r}")

    selector = ["fwmark", f"{mark:#x}/{mask:#x}", "lookup", str(table)]
    present = any(rule["priority"] == priority for rule in same)
    if managed_rule:
        # Never migrate or remove a borrowed selector on the service path.
        if not present:
            subprocess.run(command + ["add", *managed_rule], check=True)
        return not present

    if not present:
        subprocess.run(command + ["add", "pref", str(priority)] + selector, check=True)
    # Preserve the new rule if migration fails. Never delete a foreign selector.
    for rule in same:
        if rule["priority"] != priority:
            subprocess.run(command + ["del", "pref", str(rule["priority"])] + selector,
                           check=True)


# The protocol narrows deletion to our own additions even if an administrator
# replaces a route while the service is running. A tag alone never proves ownership.
PROTOCOL = "242"


def managed(family, args, rollback):
    """Track only entries added by this instance in the current network namespace."""
    namespace = os.stat("/proc/self/ns/net").st_ino
    receipt = Path(f"/run/sx-network-{namespace}{family}.json")
    owned = json.loads(receipt.read_text()) if receipt.exists() else {}

    def record():
        """Publish the current ownership list atomically."""
        if not owned:
            receipt.unlink(missing_ok=True)
            return
        pending = receipt.with_suffix(".tmp")
        pending.write_text(json.dumps(owned))
        pending.replace(receipt)

    def release(kind):
        """Delete the exact tagged selector, tolerating an already absent entry."""
        if kind not in owned:
            return
        selector = owned[kind]
        result = subprocess.run(["ip", family, kind, "del", *selector],
                                capture_output=True, env={**os.environ, "LC_ALL": "C"})
        missing = b"No such process" in result.stderr or b"No such file" in result.stderr
        if result.returncode and not missing:
            raise SystemExit(result.stderr.decode())
        del owned[kind]
        record()

    if args.stop:
        release("rule")
        release("route")
        return

    # A repeated start may reuse existing state. A changed selector needs a stop
    # first so an old entry cannot disappear from the ownership record.
    rule = ["pref", str(args.priority), "fwmark", f"{args.mark:#x}/{args.mask:#x}",
            "lookup", str(args.table), "protocol", PROTOCOL]
    route = ["local", "default", "dev", "lo", "table", str(args.table), "proto", PROTOCOL]
    if owned.get("rule", rule) != rule or owned.get("route", route) != route:
        raise SystemExit("Stop sx_network before changing policy routing parameters")

    routes = json.loads(subprocess.check_output(["ip", family, "-j", "route", "show", "table", "all"]))
    defaults = [r for r in routes if str(r.get("table")) == str(args.table) and r.get("dst") == "default"]
    if any(r.get("type") != "local" or r.get("dev") != "lo" for r in defaults):
        raise SystemExit(f"Foreign default route in table {args.table}")

    if not defaults:
        subprocess.run(["ip", family, "route", "add", *route], check=True)
        owned["route"] = route
        rollback.callback(release, "route")
        record()

    if install(family, args.priority, args.mark, args.mask, args.table, managed_rule=rule):
        owned["rule"] = rule
        rollback.callback(release, "rule")
        record()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("family", choices=("4", "6", "both"))
    for name in ("priority", "mark", "mask", "table"):
        parser.add_argument(name, type=number)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--start", action="store_true")
    mode.add_argument("--stop", action="store_true")
    args = parser.parse_args()
    if args.family == "both" and not (args.start or args.stop):
        parser.error("both requires --start or --stop")
    valid = (0 < args.priority < 32766 and 0 < args.table < 4294967296
             and 0 < args.mask <= 0xffffffff and 0 <= args.mark <= 0xffffffff
             and args.mark & args.mask == args.mark)
    if not valid:
        parser.error("Invalid priority, table or masked 32-bit mark")
    with open("/run/lock/fwmark-policy-rule.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.start or args.stop:
            # A conflict in the second family must undo only this attempt's additions.
            families = ("-4", "-6") if args.family == "both" else ("-" + args.family,)
            with ExitStack() as rollback:
                for family in families:
                    managed(family, args, rollback)
                rollback.pop_all()
            return
        install("-" + args.family, args.priority, args.mark, args.mask, args.table)


if __name__ == "__main__":
    main()
