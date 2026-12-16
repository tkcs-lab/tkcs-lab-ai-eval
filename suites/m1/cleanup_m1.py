"""Last-resort cleanup for supervisor exit, including unexpected pipe EOF."""
import os
import sys
from contextlib import contextmanager

from trace_m1 import docker, need, no_tracers


def reconcile(names, network):
    """Check each planned resource independently. Recovery never earns a pass."""
    problems = []
    for name in names:
        try:
            selector = ('ps', '-aq', '--filter', 'name=^/' + name + '$')
            if docker(*selector):
                problems.append(name)
                docker('rm', '-f', name)
                need(not docker(*selector), 'container remains')
        except Exception:
            problems.append('unverified container cleanup ' + name)
    if network:
        try:
            selector = ('network', 'ls', '--format', '{{.Name}}')
            if network in docker(*selector).splitlines():
                problems.append(network)
                docker('network', 'rm', network)
                need(network not in docker(*selector).splitlines(), 'network remains')
        except Exception:
            problems.append('unverified network cleanup ' + network)
    no_tracers()
    need(not problems, 'emergency cleanup or residual resources: ' + ', '.join(problems))


@contextmanager
def watchdog(names, network=None):
    """Arm before creation, in the single-threaded supervisor. Never read names from evidence."""
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(write_fd)
            os.setsid()
            # Non-inheritable write end closes on supervisor death, including SIGKILL.
            complete = os.read(read_fd, 1)
            reconcile(names, network)
            need(complete == b'1', 'supervisor lost during mock run')
        except BaseException as exc:
            print('M1 CLEANUP BLOCKED', exc, file=sys.stderr, flush=True)
            os._exit(1)
        os._exit(0)
    os.close(read_fd)
    try:
        yield
    finally:
        try:
            os.write(write_fd, b'1')
        finally:
            os.close(write_fd)
            _, status = os.waitpid(pid, 0)
            need(status == 0, 'cleanup watchdog failed; reconcile all planned resources')
