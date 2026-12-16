"""Inside worker, trusted initialization only. No supervisor or expected data."""
import ctypes as c
import errno
import json
import os
import platform
import resource
import sys
import socket  # preload for synthetic denial probes before applying the filter
import importlib.util
import pathlib

if platform.machine() != 'x86_64' or os.getuid() != 10001 or not __debug__:
    sys.exit(70)
resource.setrlimit(resource.RLIMIT_AS, (128 << 20, 128 << 20))
resource.setrlimit(resource.RLIMIT_CPU, (2, 3))
lib = c.CDLL('libseccomp.so.2')
lib.seccomp_init.restype = c.c_void_p
ctx = c.c_void_p(lib.seccomp_init(0x50000 | errno.EPERM))
if not ctx:
    sys.exit(71)
# Default deny, no exec, clone, networking, io_uring or mutation syscalls.
for word in """read write close lseek stat lstat fstat newfstatat getdents64 readlink readlinkat
getcwd brk mmap munmap mprotect mremap madvise futex clock_gettime getrandom
getpid gettid getuid geteuid getgid getegid rt_sigaction rt_sigreturn rt_sigprocmask
sigaltstack exit exit_group""".split():
    nr = lib.seccomp_syscall_resolve_name(word.encode())
    if nr < 0 or lib.seccomp_rule_add(ctx, 0x7fff0000, nr, 0):
        sys.exit(72)


class Comparison(c.Structure):
    _fields_ = [('arg', c.c_uint), ('op', c.c_uint), ('mask', c.c_uint64), ('value', c.c_uint64)]


# openat flags, SCMP_CMP_MASKED_EQ. Permit only ordinary read-only opens.
allowed = os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | 0x8000
cmp = Comparison(2, 7, ~allowed, 0)
if lib.seccomp_rule_add_array(ctx, 0x7fff0000, 257, 1, c.byref(cmp)):
    sys.exit(73)
print('M1_READY', flush=True)
entry, data = json.loads(sys.stdin.readline())
if lib.seccomp_load(ctx):
    sys.exit(74)
import io
sys.stdin = io.StringIO(json.dumps(data))
exec(compile(entry, '/workspace/tests/check.py', 'exec'),
     {'__name__': '__main__', '__file__': '/workspace/tests/check.py'})
