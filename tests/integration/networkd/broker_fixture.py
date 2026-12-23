"""Private parent for namespace-isolated data-plane tests."""
from contextlib import contextmanager
import tarfile
from service_validation_test import spawn, request


@contextmanager
def broker(build, archive):
    with tarfile.open(archive) as source:
        main = source.extractfile('smithproxy.cfg').read()
        network = source.extractfile('network.cfg').read()
    # Migration intentionally leaves activation to an operator.
    if b'enabled = false;' in network:
        network = network.replace(b'enabled = false;', b'enabled = true;', 1)
    else:
        network = network.replace(b'{', b'{ enabled = true;', 1)

    sock, proc = spawn(build / 'smithproxy-networkd')
    try:
        assert request(sock, 4, main, network) == 0
        assert request(sock, 5) == 0
        yield sock
    finally:
        sock.close()
        assert proc.wait(timeout=8) == 0
