"""Verify the bounded event history and cursor across broker restarts."""
from pathlib import Path
import struct
import sys
from service_validation_test import spawn, request as exchange


def request(peer, op, cursor=(b'\0' * 16, 0), reserved=0):
    peer.send(struct.pack('!IHHIBBHHHI16s16s', 0x53584e44, 1, op, 123,
        reserved, 0, 0, 0, 0, 0, cursor[0], struct.pack('!Q', cursor[1]) + b'\0' * 8))
    return peer.recv(1024)

def read(peer, cursor=(b'\0' * 16, 0)):
    packet = request(peer, 8, cursor)
    assert len(packet) == 436
    magic, version, status, ident, error, diagnostic, generation, sequence, stamp, flags, level, message = struct.unpack('!IHHIi128s16sQQHH256s', packet)
    assert (magic, version, status, ident) == (0x53584e44, 1, 0, 123)
    return (generation, sequence), flags, message.split(b'\0')[0]


binary = Path(sys.argv[1]).resolve() / 'smithproxy-networkd'
peer, child = spawn(binary)
with peer:
    assert exchange(peer, 4, b'settings={};', b'network={enabled=false;};') == 0
    cursor, flags, message = read(peer)
    assert flags & 1 and b'disabled' in message
    assert not read(peer, cursor)[1] & 1
    # Warnings must survive even if no debug topic was enabled. Duplicate
    # rejected reloads should not consume the full operational event history.
    for _ in range(3):
        assert exchange(peer, 4, b'settings={};', b'network={placement="invalid";};') != 0
    warning = request(peer, 8, cursor)
    assert struct.unpack_from('!H', warning, 178)[0] == 2
    cursor, flags, message = read(peer, cursor)
    assert b'network.lifecycle' in message and not read(peer, cursor)[1] & 1
    print('PASS rejected reload warning without tracing and duplicate suppression')
    assert struct.unpack_from('!H', request(peer, 8, reserved=4), 6)[0] == 1
    for _ in range(260):
        assert exchange(peer, 999) == 1
    oldest = read(peer, cursor)
    assert oldest[1] & 4 and oldest[1] & 1
    assert read(peer, cursor) == oldest
assert child.wait(timeout=5) == 0

peer, child = spawn(binary)
with peer:
    assert read(peer, cursor)[1] & 2
assert child.wait(timeout=5) == 0
print('PASS event cursor, malformed request, overflow and restart')
