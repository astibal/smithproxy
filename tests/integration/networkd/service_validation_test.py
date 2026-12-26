#!/usr/bin/env python3
"""Exercise the actual child on an anonymous channel without touching host rules."""
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys

MAGIC = 0x53584e44


def spawn(binary):
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    parent.settimeout(8)
    # Popen only inherits the socket; use exec to give it the broker's fixed fd.
    code = ('import os,sys; os.dup2(int(sys.argv[1]),3,inheritable=True); '
            'os.execv(sys.argv[2],[sys.argv[2],"--broker"])')
    with child:
        process = subprocess.Popen([sys.executable, '-c', code, str(child.fileno()), binary],
                                   pass_fds=(child.fileno(),))
    return parent, process


def request(sock, op, *documents):
    sock.sendall(struct.pack('!IHHI44x', MAGIC, 1, op, 101))
    for doc in documents:
        sock.sendall(struct.pack('!I', len(doc)))
        for i in range(0, len(doc), 32768):
            sock.sendall(doc[i:i+32768])
    reply = sock.recv(1024)
    magic, version, status, seq = struct.unpack_from('!IHHI', reply)
    assert (magic, version, seq) == (MAGIC, 1, 101)
    assert len(reply) == (436 if op == 8 else 144)
    return status


def main():
    binary = Path(sys.argv[1]).resolve() / 'smithproxy-networkd'
    assert subprocess.run([binary, '--broker'], close_fds=True).returncode != 0
    assert subprocess.run([binary, 'archive', 'socket']).returncode != 0
    sock, proc = spawn(binary)
    with sock:
        assert request(sock, 3) == 0
        assert request(sock, 5) != 0
        explicit = b'settings={accept_tproxy=false;accept_redirect=false;};'
        assert request(sock, 4, explicit, b'network={enabled=true;};') == 0
        assert request(sock, 4, b'settings={};', b'network={};' + b' ' * 300000) == 0
        assert request(sock, 4, explicit, b'network={tenant_index=1;};') != 0
        assert request(sock, 4, explicit, b'network={};settings={};') != 0
        assert request(sock, 4, explicit, b'network={tenant_ranges=[];};') != 0
        assert request(sock, 4, explicit, b'network={}; # @include') != 0
        assert request(sock, 8) == 0
        assert request(sock, 5) != 0
    assert proc.wait(timeout=5) == 0
    for malformed in (b'bad', struct.pack('!IHHI44x', MAGIC, 1, 4, 102)):
        sock, proc = spawn(binary)
        with sock:
            sock.sendall(malformed)
            if len(malformed) == 56:
                sock.sendall(struct.pack('!I', 0xffffffff))
            assert proc.wait(timeout=5) != 0
    print('PASS private broker, idle, large documents, invalid updates, EOF and framing')


if __name__ == '__main__':
    main()
