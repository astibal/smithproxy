#!/usr/bin/env python3
"""Live loopback tests: pass the freshly built smithproxy-cli-broker as argv[1]."""
import json
import secrets
import contextlib
import io
import tarfile
import logging
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

import paramiko

BROKER = str(Path(sys.argv.pop(1)).resolve())
logging.getLogger('paramiko').setLevel(logging.CRITICAL)


def free_port(address="127.0.0.1"):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family) as sock:
        sock.bind((address, 0))
        return sock.getsockname()[1]


class Lab:
    def __init__(self, key_type="ed25519", tenant=0, default_port=False, address="127.0.0.1",
                 ssh_interface=None, plain_interface=None, omit_key=False):
        self.tmp = tempfile.TemporaryDirectory(prefix='ssh-cli-test-')
        self.path = Path(self.tmp.name)
        self.key = self.path / 'host'
        subprocess.run(['ssh-keygen', '-q', '-t', key_type, '-N', '', '-f', str(self.key)], check=True)
        archive = self.path / 'config.cftar'
        entries = {
            'manifest.json': b'{"format":"smithproxy-cftar","version":1}',
            'smithproxy.cfg': b'settings = {};',
            'smithproxy.startup.cfg': b'',
        }
        if not omit_key:
            entries['pki/admin/ssh/hostkeys/ed25519'] = self.key.read_bytes()
        with tarfile.open(archive, 'w', format=tarfile.USTAR_FORMAT) as output:
            for name, content in entries.items():
                entry = tarfile.TarInfo(name)
                entry.size = len(content)
                entry.mode = 0o600
                output.addfile(entry, io.BytesIO(content))
        archive.chmod(0o600)
        self.core = socket.socket(socket.AF_UNIX)
        self.core.bind(str(self.path / 'core'))
        self.core.listen()
        self.core.settimeout(.1)
        self.stopping = threading.Event()
        self.headers = []
        self.clients = []
        self.workers = []
        self.acceptor = threading.Thread(target=self.accept)
        self.acceptor.start()
        self.auth_requests = []
        self.auth_response = None
        self.auth_handler = None
        self.auth_delay = 0
        self.enrollment_users = set()
        self.tickets = set()
        self.front_connections = 0
        self.last_authentication_banner = None
        self.auth = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.auth.bind(str(self.path / 'auth'))
        self.auth.listen()
        self.auth.settimeout(.1)
        self.front = socket.socket(socket.AF_UNIX)
        self.front.bind(str(self.path / 'front'))
        self.front.listen()
        self.front.settimeout(.1)
        self.auth_thread = threading.Thread(target=self.accept_auth)
        self.front_thread = threading.Thread(target=self.accept_front)
        self.auth_thread.start()
        self.front_thread.start()
        self.address = address
        self.plain = free_port()
        self.ssh = 2200 + tenant if default_port else free_port(address)
        self.log = open(self.path / 'log', 'w+')
        args = [BROKER, '--comm-cli', str(self.path / 'core'), '--listen-port', str(self.plain),
                '--tenant-index', str(tenant),
                '--config', str(archive), '--ssh-auth-socket', str(self.path / 'auth'),
                '--ssh-cli-socket', str(self.path / 'front')]
        if address != '127.0.0.1':
            args += ['--ssh-address', address]
        if ssh_interface is not None:
            args += ['--ssh-bind-interface', ssh_interface]
        if plain_interface is not None:
            args += ['--bind-interface', plain_interface]
        if not default_port:
            args += ['--ssh-port', str(self.ssh-tenant)]
        self.process = subprocess.Popen(args, stdout=self.log, stderr=self.log)

    def accept_auth(self):
        while not self.stopping.is_set():
            try:
                client, _ = self.auth.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with client:
                client.settimeout(1)
                try:
                    request = json.loads(client.recv(4096))
                    self.auth_requests.append(request)
                    if self.stopping.wait(self.auth_delay):
                        return
                    response = {'version': 1, 'status': 'rejected'}
                    if request.get('operation') == 'authentication_methods':
                        method = ('keyboard-interactive'
                                  if request.get('username') in self.enrollment_users
                                  else 'password')
                        response = {'version': 1, 'status': 'methods', 'methods': [method]}
                    elif request.get('username') == 'test' and request.get('password') == 'test':
                        ticket = secrets.token_hex(32)
                        self.tickets.add(ticket)
                        response = {'version': 1, 'status': 'accepted', 'identity': 'test',
                                    'authentication_method': 'password', 'cli_ticket': ticket}
                    if self.auth_response is not None:
                        response = self.auth_response
                    if (self.auth_handler is not None and
                            request.get('operation') != 'authentication_methods'):
                        response = self.auth_handler(request)
                    wire = response if isinstance(response, bytes) else json.dumps(response).encode()
                    client.sendall(wire)
                except (OSError, ValueError):
                    pass

    def accept_front(self):
        while not self.stopping.is_set():
            try:
                client, _ = self.front.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.front_connections += 1
            self.clients.append(client)
            thread = threading.Thread(target=self.echo, args=(client, True))
            self.workers.append(thread)
            thread.start()

    def ready(self):
        for _ in range(150):
            if self.process.poll() is not None:
                self.log.seek(0)
                raise AssertionError(self.log.read())
            try:
                with socket.create_connection(('127.0.0.1', self.plain), .1):
                    pass
                with socket.create_connection((self.address, self.ssh), .1):
                    pass
                return
            except OSError:
                time.sleep(.02)
        raise AssertionError('broker not ready')

    def accept(self):
        while not self.stopping.is_set():
            try:
                client, _ = self.core.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.clients.append(client)
            thread = threading.Thread(target=self.echo, args=(client,))
            self.workers.append(thread)
            thread.start()

    def echo(self, client, ssh=False):
        try:
            client.settimeout(3)
            header = b''
            while len(header) < 8:
                chunk = client.recv(8-len(header))
                if not chunk:
                    return
                header += chunk
            if ssh:
                if header != b'\0SXSSH1\n':
                    return
                proof = b''
                while len(proof) < 64:
                    part = client.recv(64 - len(proof))
                    if not part:
                        return
                    proof += part
                if any(value not in b'0123456789abcdef' for value in proof):
                    return
                ticket = b''
                while len(ticket) < 64:
                    part = client.recv(64 - len(ticket))
                    if not part:
                        return
                    ticket += part
                if ticket.decode() not in self.tickets:
                    return
                self.tickets.remove(ticket.decode())
                client.sendall(b'SXAUTH1\n')
                header = b'SCCL\2\1\0\0'
            self.headers.append(header)
            client.sendall(b'hello\r\n')
            data = b''
            while True:
                chunk = client.recv(16384)
                if not chunk:
                    return
                data += chunk
                client.sendall(chunk)
                if b'quit\r' in data:
                    return
        except OSError:
            pass
        finally:
            client.close()

    def connect(self, password='test', user='test'):
        tr = paramiko.Transport((self.address, self.ssh))
        tr.start_client(timeout=3)
        assert tr.remote_version == 'SSH-2.0-OpenSSH'
        expected_key = paramiko.Ed25519Key.from_private_key_file(str(self.key))
        if tr.get_remote_server_key() != expected_key:
            tr.close()
            raise AssertionError('port belongs to another SSH server')
        try:
            tr.auth_password(user, password, fallback=False)
        except BaseException:
            self.last_authentication_banner = tr.get_banner()
            tr.close()
            raise
        return tr

    def connect_interactive(self, handler, user='test'):
        tr = paramiko.Transport((self.address, self.ssh))
        tr.start_client(timeout=3)
        assert tr.remote_version == 'SSH-2.0-OpenSSH'
        expected_key = paramiko.Ed25519Key.from_private_key_file(str(self.key))
        if tr.get_remote_server_key() != expected_key:
            tr.close()
            raise AssertionError('port belongs to another SSH server')
        try:
            tr.auth_interactive(user, handler)
        except BaseException:
            tr.close()
            raise
        return tr

    def shell(self, tr):
        channel = tr.open_session(timeout=3)
        channel.settimeout(3)
        channel.get_pty()
        channel.invoke_shell()
        greeting = b''
        while len(greeting) < 7:
            chunk = channel.recv(7 - len(greeting))
            assert chunk, 'channel closed before greeting'
            greeting += chunk
        assert greeting == b'hello\r\n', repr(greeting)
        return channel

    def blocked(self):
        with socket.create_connection((self.address, self.ssh), 2) as sock:
            sock.settimeout(2)
            try:
                return sock.recv(64) == b''
            except ConnectionResetError:
                return True

    def close(self):
        was_running = self.process.poll() is None
        self.process.terminate()
        try:
            self.process.wait(4)
            if was_running and self.process.returncode != 0:
                self.log.seek(0)
                raise AssertionError(self.log.read())
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
            raise AssertionError('shutdown timeout')
        finally:
            self.stopping.set()
            self.acceptor.join()
            self.auth_thread.join()
            self.front_thread.join()
            self.auth.close()
            self.front.close()
            self.core.close()
            for client in self.clients:
                with contextlib.suppress(OSError):
                    client.shutdown(socket.SHUT_RDWR)
            for thread in self.workers:
                thread.join()
            self.log.close()
            self.tmp.cleanup()


class SshBrokerTests(unittest.TestCase):
    def lab(self, **kwargs):
        lab = Lab(**kwargs)
        self.addCleanup(lab.close)
        return lab

    def offered_methods(self, lab, user):
        transport = paramiko.Transport((lab.address, lab.ssh))
        transport.start_client(timeout=3)
        try:
            with self.assertRaises(paramiko.BadAuthenticationType) as failure:
                transport.auth_none(user)
            return failure.exception.allowed_types
        finally:
            transport.close()

    def test_password_is_the_only_method_without_enrollment(self):
        lab = self.lab()
        lab.ready()
        self.assertEqual(self.offered_methods(lab, 'alice'), ['password'])

    def test_interactive_is_the_only_method_for_enrollment_name(self):
        lab = self.lab()
        lab.ready()
        lab.enrollment_users.add('alice')
        self.assertEqual(self.offered_methods(lab, 'alice'), ['keyboard-interactive'])
        self.assertEqual(self.offered_methods(lab, 'bob'), ['password'])

    def test_forced_password_gets_enrollment_hint_only_for_matching_token(self):
        lab = self.lab()
        lab.ready()
        lab.enrollment_users.add('alice')

        with self.assertRaises(paramiko.AuthenticationException):
            lab.connect(user='alice', password='issued-token')
        self.assertFalse(any(
            request.get('operation') == 'authenticate'
            for request in lab.auth_requests), lab.auth_requests)

    def test_interactive_is_rejected_without_matching_token(self):
        lab = self.lab()
        lab.ready()

        def unexpected_prompts(_title, _instructions, _questions):
            self.fail('server requested interactive answers without an enrollment token')

        with self.assertRaises(paramiko.AuthenticationException):
            lab.connect_interactive(unexpected_prompts, user='alice')
        self.assertFalse(any(
            request.get('operation') == 'authenticate'
            for request in lab.auth_requests))

    def test_wrong_password_never_reaches_cli(self):
        lab = self.lab()
        lab.ready()
        with self.assertRaises(paramiko.AuthenticationException):
            lab.connect(password='wrong')
        self.assertEqual(lab.front_connections, 0)
        self.assertEqual(lab.auth_requests[-1]['password'], 'wrong')
        self.assertIsNone(lab.last_authentication_banner)

    def test_keyboard_interactive_completes_enrollment_challenge(self):
        lab = self.lab()
        lab.ready()
        lab.enrollment_users.add('alice')
        challenge_ticket = secrets.token_hex(32)

        def auth_handler(request):
            if request.get('operation') == 'authenticate':
                self.assertEqual(request.get('username'), 'alice')
                self.assertEqual(request.get('password'), '')
                return {
                    'version': 1,
                    'status': 'challenge_required',
                    'challenge': {
                        'ticket': challenge_ticket,
                        'kind': 'enrollment',
                        'prompts': [
                            {'id': 'enrollment_token', 'text': 'Enrollment token:', 'echo': False},
                            {'id': 'new_password', 'text': 'New password:', 'echo': False},
                            {'id': 'confirmation', 'text': 'Confirm new password:', 'echo': False},
                        ],
                    },
                }
            self.assertEqual(request.get('operation'), 'answer_challenge')
            self.assertEqual(request.get('challenge_ticket'), challenge_ticket)
            self.assertEqual(request.get('answers'), {
                'enrollment_token': 'issued-token',
                'new_password': 'new-password',
                'confirmation': 'new-password',
            })
            ticket = secrets.token_hex(32)
            lab.tickets.add(ticket)
            return {
                'version': 1,
                'status': 'accepted',
                'identity': 'alice',
                'authentication_method': 'enrollment',
                'cli_ticket': ticket,
            }

        lab.auth_handler = auth_handler
        def prompts(title, instructions, questions):
            self.assertEqual([question for question, _ in questions], [
                'Enrollment token:', 'New password:', 'Confirm new password:'])
            return ['issued-token', 'new-password', 'new-password']

        with lab.connect_interactive(prompts, user='alice') as transport:
            channel = lab.shell(transport)
            channel.sendall(b'quit\r')
            self.assertEqual(channel.recv(64), b'quit\r')

        lab.enrollment_users.remove('alice')
        self.assertEqual(self.offered_methods(lab, 'alice'), ['password'])

    def test_rejected_enrollment_challenge_never_reaches_cli(self):
        lab = self.lab()
        lab.ready()
        lab.enrollment_users.add('alice')
        challenge_ticket = secrets.token_hex(32)

        def auth_handler(request):
            if request.get('operation') == 'authenticate':
                return {
                    'version': 1,
                    'status': 'challenge_required',
                    'challenge': {
                        'ticket': challenge_ticket,
                        'kind': 'enrollment',
                        'prompts': [
                            {'id': 'enrollment_token', 'text': 'Enrollment token:', 'echo': False},
                            {'id': 'new_password', 'text': 'New password:', 'echo': False},
                            {'id': 'confirmation', 'text': 'Confirm new password:', 'echo': False},
                        ],
                    },
                }
            return {'version': 1, 'status': 'rejected'}

        lab.auth_handler = auth_handler

        def prompts(_title, _instructions, questions):
            if len(questions) == 1:
                return ['']
            return ['wrong-token', 'new-password', 'new-password']

        with self.assertRaises(paramiko.AuthenticationException):
            lab.connect_interactive(prompts, user='alice')
        self.assertEqual(lab.front_connections, 0)

    def test_missing_auth_socket_fails_closed(self):
        lab = self.lab()
        lab.ready()
        (lab.path / 'auth').unlink()
        with self.assertRaises(paramiko.AuthenticationException):
            lab.connect()
        self.assertEqual(lab.front_connections, 0)

    def test_invalid_auth_responses_fail_closed(self):
        lab = self.lab()
        lab.ready()
        for reply in [b'not json', {'version': 1, 'status': 'accepted'},
                      {'version': 1, 'status': 'throttled', 'retry_after_seconds': 60},
                      {'version': 2, 'status': 'accepted', 'cli_ticket': 'a' * 64}]:
            lab.auth_response = reply
            with self.assertRaises(paramiko.AuthenticationException):
                lab.connect()
        self.assertEqual(lab.front_connections, 0)

    def test_auth_timeout_does_not_block_existing_shell(self):
        lab = self.lab()
        lab.ready()
        with lab.connect() as transport:
            channel = lab.shell(transport)
            lab.auth_delay = 5
            done = threading.Event()
            failures = []
            def login():
                try:
                    lab.connect()
                    failures.append('unexpected success')
                except paramiko.AuthenticationException:
                    pass
                except Exception as error:
                    failures.append(repr(error))
                finally:
                    done.set()
            thread = threading.Thread(target=login)
            thread.start()
            try:
                time.sleep(.2)
                before = time.monotonic()
                channel.sendall(b'alive\r')
                self.assertEqual(channel.recv(6), b'alive\r')
                self.assertLess(time.monotonic() - before, 1)
                self.assertTrue(done.wait(4))
                self.assertEqual(failures, [])
            finally:
                thread.join(5)

    def test_coexistence_tenant_port_and_independent_channels(self):
        lab = self.lab(tenant=3)
        lab.ready()
        with lab.connect() as first, lab.connect() as second:
            a, b = lab.shell(first), lab.shell(second)
            a.sendall(b'help\r')
            self.assertEqual(a.recv(64), b'help\r')
            b.sendall(b'quit\r')
            self.assertEqual(b.recv(64), b'quit\r')
            self.assertEqual(b.recv_exit_status(), 0)
            with socket.create_connection(('127.0.0.1', lab.plain), 2) as plain:
                self.assertEqual(plain.recv(64), b'hello\r\n')
            self.assertIn(b'SCCL\x02\x01\0\0', lab.headers)
            self.assertIn(b'SCCL\x01\0\0\0', lab.headers)

    def test_default_port_and_next_tenant_coexist(self):
        for port in (2200, 2201):
            with socket.socket() as probe:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    probe.bind(('127.0.0.1', port))
                except OSError:
                    self.skipTest(f'port {port} is occupied by another listener')
        first = self.lab(default_port=True)
        second = self.lab(default_port=True, tenant=1)
        first.ready()
        second.ready()
        self.assertEqual((first.ssh, second.ssh), (2200, 2201))
        for lab in (first, second):
            with lab.connect() as transport:
                channel = lab.shell(transport)
                channel.sendall(b'help\r')
                self.assertEqual(channel.recv(64), b'help\r')

    def test_ipv6_loopback_transport(self):
        lab = self.lab(address='::1')
        lab.ready()
        with lab.connect() as transport:
            channel = lab.shell(transport)
            channel.sendall(b'help\r')
            self.assertEqual(channel.recv(64), b'help\r')

    def test_exec_subsystem_forwarding_and_second_channel_rejected(self):
        lab = self.lab(); lab.ready()
        for request in ('exec', 'subsystem'):
            with lab.connect() as tr:
                ch = tr.open_session(timeout=3)
                ch.settimeout(3)
                with self.assertRaises(paramiko.SSHException):
                    ch.exec_command('id') if request == 'exec' else ch.invoke_subsystem('sftp')
        with lab.connect() as tr:
            lab.shell(tr)
            with self.assertRaises(paramiko.ChannelException):
                tr.open_session(timeout=3)
            with self.assertRaises(paramiko.ChannelException):
                tr.open_channel('direct-tcpip', ('127.0.0.1',22), ('127.0.0.1',1234), timeout=3)
            with self.assertRaises(paramiko.SSHException):
                tr.request_port_forward('127.0.0.1', 0)

    def test_five_failed_logins_ban_without_breaking_plaintext(self):
        lab = self.lab(); lab.ready()
        for _ in range(5):
            with self.assertRaises((paramiko.AuthenticationException, paramiko.SSHException, EOFError)):
                lab.connect(password='invalid\x01')
        self.assertTrue(lab.blocked())
        with socket.create_connection(('127.0.0.1', lab.plain), 2) as plain:
            self.assertEqual(plain.recv(64), b'hello\r\n')

    def test_invalid_channel_data_immediately_bans_existing_and_new_sessions(self):
        lab = self.lab(); lab.ready()
        with lab.connect() as first, lab.connect() as second:
            a, b = lab.shell(first), lab.shell(second)
            a.sendall(b'\0')
            self.assertEqual(a.recv(64), b'')
            self.assertEqual(b.recv(64), b'')
            self.assertTrue(lab.blocked())

    def test_fragmented_escape_and_timeout(self):
        lab = self.lab(); lab.ready()
        with lab.connect() as tr:
            ch = lab.shell(tr)
            ch.sendall(b'\x1b'); time.sleep(.05)
            self.assertFalse(ch.recv_ready())
            ch.sendall(b'['); time.sleep(.05)
            self.assertFalse(ch.recv_ready())
            ch.sendall(b'A')
            self.assertEqual(ch.recv(64), b'\x1b[A')
            ch.sendall(b'\x1b')
            self.assertEqual(ch.recv(64), b'')
            self.assertTrue(lab.blocked())

    def test_valid_core_login_needs_no_development_switch(self):
        lab = self.lab(); lab.ready()
        listeners = [line.split()[1] for line in Path('/proc/net/tcp').read_text().splitlines()[1:]
                     if line.split()[3] == '0A'
                     and int(line.split()[1].split(':')[1], 16) == lab.ssh]
        self.assertEqual(listeners, [f'0100007F:{lab.ssh:04X}'])
        with lab.connect(user='test', password='test') as transport:
            channel = lab.shell(transport)
            channel.sendall(b'help\r')
            self.assertEqual(channel.recv(64), b'help\r')

    def test_missing_host_key_fails_closed(self):
        lab = self.lab(omit_key=True)
        self.assertNotEqual(lab.process.wait(3), 0)

    def test_rsa_host_key_fails_closed(self):
        lab = self.lab(key_type='rsa')
        self.assertNotEqual(lab.process.wait(3), 0)

    def test_interface_bind_on_both_listeners(self):
        lab = self.lab(ssh_interface='lo', plain_interface='lo')
        lab.ready()
        with lab.connect() as transport:
            channel = lab.shell(transport)
            channel.sendall(b'help\r')
            self.assertEqual(channel.recv(64), b'help\r')
        with socket.create_connection(('127.0.0.1', lab.plain), 2) as plain:
            self.assertEqual(plain.recv(64), b'hello\r\n')

    def test_unknown_interfaces_fail_closed(self):
        for option in ('ssh_interface', 'plain_interface'):
            with self.subTest(option=option):
                lab = self.lab(**{option: 'sx-no-such-if'})
                self.assertNotEqual(lab.process.wait(3), 0)

    def test_overlong_interfaces_fail_closed(self):
        for option in ('ssh_interface', 'plain_interface'):
            with self.subTest(option=option):
                lab = self.lab(**{option: 'lo' + 'x' * 32})
                self.assertNotEqual(lab.process.wait(3), 0)

    def test_openssh_client_verifies_host_key_and_exit_status(self):
        lab = self.lab(); lab.ready()
        known = lab.path / 'known_hosts'
        known.write_text(f'[127.0.0.1]:{lab.ssh} ' + (lab.path / 'host.pub').read_text())
        askpass = lab.path / 'askpass'
        askpass.write_text('#!/bin/sh\nprintf test\n'); askpass.chmod(0o700)
        env = dict(os.environ, SSH_ASKPASS=str(askpass), SSH_ASKPASS_REQUIRE='force', DISPLAY='test')
        result = subprocess.run(['ssh','-F','/dev/null','-oStrictHostKeyChecking=yes',
            '-oUserKnownHostsFile='+str(known),'-oPreferredAuthentications=password',
            '-oPubkeyAuthentication=no','-oNumberOfPasswordPrompts=1','-oConnectTimeout=3',
            '-p',str(lab.ssh),'test@127.0.0.1'],input=b'quit\r',capture_output=True,env=env,timeout=5)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn(b'hello',result.stdout)
        if os.environ.get('SMITHPROXY_EXPECT_PQ_KEX') == '1':
            self.assertNotIn(b'not using a post-quantum key exchange', result.stderr)

    def test_openssh_client_completes_keyboard_interactive_enrollment(self):
        lab = self.lab(); lab.ready()
        lab.enrollment_users.add('alice')
        challenge_ticket = secrets.token_hex(32)

        def auth_handler(request):
            if request.get('operation') == 'authenticate':
                return {
                    'version': 1,
                    'status': 'challenge_required',
                    'challenge': {
                        'ticket': challenge_ticket,
                        'kind': 'enrollment',
                        'prompts': [
                            {'id': 'enrollment_token', 'text': 'Enrollment token:', 'echo': False},
                            {'id': 'new_password', 'text': 'New password:', 'echo': False},
                            {'id': 'confirmation', 'text': 'Confirm new password:', 'echo': False},
                        ],
                    },
                }
            self.assertEqual(request.get('answers'), {
                'enrollment_token': 'issued-token',
                'new_password': 'new-password',
                'confirmation': 'new-password',
            })
            ticket = secrets.token_hex(32)
            lab.tickets.add(ticket)
            return {
                'version': 1,
                'status': 'accepted',
                'identity': 'alice',
                'authentication_method': 'enrollment',
                'cli_ticket': ticket,
            }

        lab.auth_handler = auth_handler
        known = lab.path / 'known_hosts'
        known.write_text(f'[127.0.0.1]:{lab.ssh} ' + (lab.path / 'host.pub').read_text())
        askpass = lab.path / 'askpass'
        askpass.write_text(
            '#!/bin/sh\n'
            'case "$1" in\n'
            '  *Enrollment*) printf issued-token ;;\n'
            '  *Confirm*) printf new-password ;;\n'
            '  *password*) printf new-password ;;\n'
            '  *) exit 1 ;;\n'
            'esac\n')
        askpass.chmod(0o700)
        env = dict(
            os.environ,
            SSH_ASKPASS=str(askpass),
            SSH_ASKPASS_REQUIRE='force',
            DISPLAY='test')
        result = subprocess.run([
            'ssh', '-F', '/dev/null', '-oStrictHostKeyChecking=yes',
            '-oUserKnownHostsFile=' + str(known),
            '-oPreferredAuthentications=keyboard-interactive',
            '-oKbdInteractiveAuthentication=yes', '-oPasswordAuthentication=no',
            '-oPubkeyAuthentication=no', '-oConnectTimeout=3',
            '-p', str(lab.ssh), 'alice@127.0.0.1',
        ], input=b'quit\r', capture_output=True, env=env, timeout=5)

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b'hello', result.stdout)
        if os.environ.get('SMITHPROXY_EXPECT_PQ_KEX') == '1':
            self.assertNotIn(b'not using a post-quantum key exchange', result.stderr)

    def test_openssh_forced_password_explains_enrollment_requirement(self):
        lab = self.lab(); lab.ready()
        lab.enrollment_users.add('alice')
        known = lab.path / 'known_hosts'
        known.write_text(f'[127.0.0.1]:{lab.ssh} ' + (lab.path / 'host.pub').read_text())
        askpass = lab.path / 'askpass'
        askpass.write_text('#!/bin/sh\nprintf issued-token\n')
        askpass.chmod(0o700)
        env = dict(
            os.environ,
            SSH_ASKPASS=str(askpass),
            SSH_ASKPASS_REQUIRE='force',
            DISPLAY='test')
        result = subprocess.run([
            'ssh', '-F', '/dev/null', '-oStrictHostKeyChecking=yes',
            '-oUserKnownHostsFile=' + str(known),
            '-oPreferredAuthentications=password', '-oPubkeyAuthentication=no',
            '-oNumberOfPasswordPrompts=1', '-oConnectTimeout=3',
            '-p', str(lab.ssh), 'alice@127.0.0.1',
        ], capture_output=True, env=env, timeout=5)

        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'Permission denied (keyboard-interactive)', result.stderr)
        self.assertFalse(any(
            request.get('operation') == 'authenticate'
            for request in lab.auth_requests))

    def test_slow_handshakes_do_not_block_other_sessions_or_shutdown(self):
        lab = self.lab(); lab.ready()
        slow = [socket.create_connection(('127.0.0.1',lab.ssh),2) for _ in range(3)]
        for sock in slow:
            self.addCleanup(sock.close)
        with lab.connect() as tr:
            ch = lab.shell(tr)
            ch.sendall(b'quit\r')
            self.assertEqual(ch.recv(64),b'quit\r')
        started = time.monotonic()
        lab.process.terminate()
        self.assertEqual(lab.process.wait(3),0)
        self.assertLess(time.monotonic()-started,2)

    def test_rekey_and_large_transfer_preserve_data(self):
        lab = self.lab(); lab.ready()
        with lab.connect() as tr:
            ch = lab.shell(tr)
            tr.renegotiate_keys()
            payload = b'a' * (512 * 1024)
            failure = []
            def send():
                try:
                    ch.sendall(payload)
                except Exception as error:
                    failure.append(error)
            sender = threading.Thread(target=send)
            sender.start()
            received = b''
            try:
                while len(received) < len(payload):
                    chunk = ch.recv(32768)
                    self.assertTrue(chunk)
                    received += chunk
            finally:
                sender.join(4)
            self.assertFalse(sender.is_alive())
            self.assertFalse(failure)
            self.assertEqual(received,payload)

    @unittest.expectedFailure
    def test_embedded_nul_login_rejected(self):
        # libssh 0.11's server C-string API loses the SSH string length. Keep this
        # contract test visible until a length-preserving API is available.
        lab = self.lab(); lab.ready()
        with self.assertRaises(paramiko.AuthenticationException):
            with lab.connect(password='test\0invalid'):
                pass


if __name__ == '__main__':
    unittest.main()
