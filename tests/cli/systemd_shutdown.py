"""Stop a disposable Core unit with the packaged service's signal policy."""

import os
from pathlib import Path
import pwd
import re
import subprocess
import sys
import tempfile
import time
import uuid

from admin_ssh_identity_startup import configure_archive, free_port


def run(binary, source):
    if os.geteuid() or not Path("/run/systemd/system").is_dir():
        print("SKIP: requires root and systemd as PID 1")
        return 77

    template = Path(__file__).resolve().parents[2] / "etc/service/systemd/sx-core@.service"
    modes = re.findall(r"^KillMode=(.+)$", template.read_text(), re.MULTILINE)
    mode = modes[-1] if modes else "control-group"
    unit = f"sx-stop-test-{uuid.uuid4().hex}.service"
    try:
        user = pwd.getpwnam("sx")
    except KeyError:
        user = pwd.getpwnam("nobody")

    with tempfile.TemporaryDirectory(dir="/var/tmp") as tmp:
        archive = Path(tmp) / "smithproxy.cftar"
        configure_archive(binary.with_name("smithproxy-cftar"), source, archive,
                          free_port(), data_dir=tmp, enable_gre=True)
        for path in (tmp, archive):
            os.chown(path, user.pw_uid, user.pw_gid)

        # Keep network setup, production sockets and logs outside this test.
        command = [
            "systemd-run", "--quiet", "--wait", "--pipe", "--collect", "--unit", unit,
            "-p", f"KillMode={mode}", "-p", "PrivateNetwork=yes",
            "-p", "TemporaryFileSystem=/run /var/log", "-p", "RuntimeMaxSec=45",
            "-p", "TimeoutStopSec=20", "-p", "ExecStopPost=/usr/bin/printenv SERVICE_RESULT EXIT_CODE EXIT_STATUS",
            *(["--setenv=LD_LIBRARY_PATH"] if "LD_LIBRARY_PATH" in os.environ else []),
            str(binary), "--config-file", str(archive), "--run-as", user.pw_name, "--no-pidfile",
        ]
        with tempfile.TemporaryFile(mode="w+") as log:
            process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
            ready = False
            try:
                for _ in range(150):
                    if process.poll() is not None:
                        break
                    status = subprocess.run(
                        ["systemctl", "show", unit, "-p", "MainPID", "--value"],
                        capture_output=True, text=True, check=False)
                    pid = status.stdout.strip()
                    if pid.isdigit() and pid != "0":
                        root = Path("/proc") / pid
                        children = root / "task" / pid / "children"
                        listening = (root / "root/run/smithproxy/cli.sock").is_socket()
                        if listening and len(children.read_text().split()) >= 5:
                            ready = True
                            break
                    time.sleep(0.1)
            finally:
                stopped = subprocess.run(["systemctl", "stop", unit], check=False)
                process.wait(timeout=25)
                log.seek(0)
                output = log.read()
                print(output)

            assert ready, "CLI, API, GRE and two helpers did not become ready"
            assert stopped.returncode == process.returncode == 0
            assert output.splitlines()[-3:] == ["success", "exited", "0"]
            assert "did not stop cleanly" not in output
            print(f"KillMode={mode}: clean shutdown")
    return 0


if __name__ == "__main__":
    sys.exit(run(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()))
