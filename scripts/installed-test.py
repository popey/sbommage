#!/usr/bin/env python3
"""Exercise Sbommage navigation using a test-owned SPDX document."""
import errno
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time

COMMAND = sys.argv[1:]
if COMMAND[:1] == ['--']:
    COMMAND.pop(0)
if not COMMAND:
    raise SystemExit('Usage: installed-test.py -- snap run sbommage')
RESULTS = Path('test-results').resolve()
RESULTS.mkdir(exist_ok=True)
ANSI = re.compile(rb'\x1b\[[0-?]*[ -/]*[@-~]')


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def run(directory, *args):
    result = subprocess.run(COMMAND + list(args), cwd=directory, capture_output=True,
                            text=True, timeout=30, check=True)
    if 'Error:' in result.stdout or 'panicked' in result.stderr:
        raise AssertionError(result.stdout + result.stderr)
    return result.stdout


def terminal(directory, name, args, steps):
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(directory)
        os.environ['TERM'] = 'xterm-256color'
        os.environ['XDG_CONFIG_HOME'] = str(directory / 'config')
        os.environ['XDG_DATA_HOME'] = str(directory / 'data')
        os.execvp(COMMAND[0], COMMAND + args)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack('HHHH', 40, 100, 0, 0))
    transcript = bytearray()
    status = None
    try:
        for expected, keys in steps:
            start = len(transcript)
            deadline = time.monotonic() + 20
            while expected.encode() not in ANSI.sub(b'', bytes(transcript[start:])):
                if time.monotonic() > deadline:
                    raise AssertionError(f'{name}: terminal did not show {expected!r}')
                if not select.select([fd], [], [], 0.2)[0]:
                    continue
                try:
                    data = os.read(fd, 65536)
                except OSError as error:
                    if error.errno == errno.EIO:
                        raise AssertionError(f'{name}: exited before {expected!r}') from error
                    raise
                if not data:
                    raise AssertionError(f'{name}: closed before {expected!r}')
                transcript.extend(data)
                if b'\x1b[6n' in data:
                    os.write(fd, b'\x1b[1;1R')
            os.write(fd, keys)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            exited, status = os.waitpid(pid, os.WNOHANG)
            if exited:
                require(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, f'{name}: failed exit')
                break
            time.sleep(0.1)
        else:
            status = None
            raise AssertionError(f'{name}: did not quit')
        visible = ANSI.sub(b'', bytes(transcript))
        require(b'Package Details' in visible and b'Version: 3.2.1' in visible, 'Selected package details or version are missing')
        require(b'Name: zebra-library' in visible and b'Organization: Zebra Example' in visible, 'Selected package name or supplier are missing')
        require(b'Traceback' not in transcript and b'Error:' not in transcript, 'Terminal reported an application error')
    finally:
        (RESULTS / (name + '.terminal')).write_bytes(transcript)
        if status is None:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
        os.close(fd)


with tempfile.TemporaryDirectory(prefix='sbommage-check-', dir=Path.home()) as temporary:
    directory = Path(temporary)
    fixture = directory / 'navigation.spdx.json'
    fixture.write_bytes((Path(__file__).resolve().parents[1] / 'tests/navigation.spdx.json').read_bytes())
    result = dict(command=COMMAND, passed=False, checks=[])
    try:
        require('Interactive terminal frontend' in run(directory, '--help'), 'Application help output differs')
        terminal(directory, 'navigation', [str(fixture)], [
            ('Loaded SPDX SBOM', b't'),
            ('Viewing by package type.', b'c'),
            ('Viewing by license.', b's'),
            ('Viewing by supplier.', b'n'),
            ('Viewing by package name.', b'/'),
            ('Search:', b'zebra'),
            ('zebra-library', b'\r'),
            ('Search complete', b'\r'),
            ('3.2.1', b'q'),
        ])
        result['checks'] = ['command help', 'load test-owned SPDX', 'type/license/supplier/name views',
                            'search expands and selects package', 'package detail version', 'clean terminal quit']
        result['passed'] = True
    finally:
        (RESULTS/'result.json').write_text(json.dumps(result, indent=2)+'\n')
        if (directory/'sbommage_debug.txt').exists():
            (RESULTS/'debug.log').write_bytes((directory/'sbommage_debug.txt').read_bytes())
print('Sbommage navigation checks passed')
