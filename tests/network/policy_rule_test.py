#!/usr/bin/env python3
"""Run inside a disposable network namespace with a policy helper argument."""
import json
import subprocess
import sys

HELPER = sys.argv[1]


def ip(*args):
    return subprocess.check_output(['ip', *args], text=True)


def ensure(*args, succeeds=True):
    result = subprocess.run([sys.executable, HELPER, *args], capture_output=True, text=True)
    assert (result.returncode == 0) == succeeds, result.stderr


ip('rule', 'add', 'pref', '999', 'fwmark', '1/1', 'table', '100')
ensure('4', '29100', '1', '1', '100')
ensure('4', '29100', '1', '1', '100')
rules = json.loads(ip('-j', 'rule'))
assert len([rule for rule in rules if rule['priority'] == 29100]) == 1
assert not any(rule['priority'] == 999 for rule in rules)

ensure('4', '29800', '0x20000', '0xffff0000', '10002')
ensure('4', '29800', '0x1020000', '0xffff0000', '10258')
ensure('4', '29800', '0x20000', '0xffff0000', '20002', succeeds=False)
ip('rule', 'add', 'pref', '29001', 'table', '123')
before = ip('-j', 'rule')
ensure('4', '29001', '1', '1', '100', succeeds=False)
assert before == ip('-j', 'rule')

ensure('6', '29100', '1', '1', '100')
ensure('6', '29100', '1', '1', '100')
print('PASS: migration, idempotence, disjoint marks, collision protection and IPv6')

ip('link', 'set', 'lo', 'up')
for family in ('4', '6'):
    flag = '-' + family
    spec = (family, '29101', '2', '3', '101')
    def rules():
        return [r for r in json.loads(ip(flag, '-j', 'rule')) if r['priority'] == 29101]

    def routes():
        return [r for r in json.loads(ip(flag, '-j', 'route', 'show', 'table', 'all'))
                if str(r.get('table')) == '101']

    ensure(*spec, '--start')
    ensure(*spec, '--start')
    assert len(rules()) == len(routes()) == 1
    ensure(*spec, '--stop')
    ensure(*spec, '--stop')
    assert not rules() and not routes()

    # Pre-existing resources must survive a complete start/stop cycle.
    ip(flag, 'rule', 'add', 'pref', '29101', 'fwmark', '2/3', 'lookup', '101')
    ip(flag, 'route', 'add', 'local', 'default', 'dev', 'lo', 'table', '101')
    before = rules(), routes()
    ensure(*spec, '--start')
    ensure(*spec, '--stop')
    assert before == (rules(), routes())

    ip(flag, 'route', 'del', 'local', 'default', 'dev', 'lo', 'table', '101')
    ip(flag, 'rule', 'del', 'pref', '29101', 'fwmark', '2/3', 'lookup', '101')
    ip(flag, 'rule', 'add', 'pref', '29101', 'lookup', '102')
    ensure(*spec, '--start', succeeds=False)
    assert not routes() and len(rules()) == 1
    ip(flag, 'rule', 'del', 'pref', '29101', 'lookup', '102')

    # A replacement made while running is no longer owned by sx_network.
    ensure(*spec, '--start')
    ip(flag, 'rule', 'del', 'pref', '29101')
    ip(flag, 'rule', 'add', 'pref', '29101', 'fwmark', '2/3', 'lookup', '101')
    ip(flag, 'route', 'replace', 'local', 'default', 'dev', 'lo', 'table', '101', 'proto', 'static')
    ensure(*spec, '--stop')
    assert len(rules()) == len(routes()) == 1
print('PASS: owned, borrowed, conflicting and replaced IPv4/IPv6 routes and rules')

ip('-6', 'rule', 'add', 'pref', '29102', 'lookup', '103')
before = ip('-4', '-j', 'rule'), ip('-4', '-j', 'route', 'show', 'table', 'all')
ensure('both', '29102', '4', '7', '104', '--start', succeeds=False)
assert before == (ip('-4', '-j', 'rule'), ip('-4', '-j', 'route', 'show', 'table', 'all'))
print('PASS: IPv6 conflict rolls back IPv4 setup')
