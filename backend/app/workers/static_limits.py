"""Linux resource and syscall restrictions for passive parser children."""

import ctypes
import errno
import socket
import sys


def restrict_parser() -> None:
    if sys.platform != "linux":
        raise RuntimeError("Linux parser isolation is unavailable.")
    import resource

    for limit, target in (
        (resource.RLIMIT_AS, 256 * 1024 * 1024),
        (resource.RLIMIT_CPU, 3),
        (resource.RLIMIT_FSIZE, 1100 * 1024),
        (resource.RLIMIT_NOFILE, 48),
        (resource.RLIMIT_CORE, 0),
    ):
        _, hard = resource.getrlimit(limit)
        value = min(target, hard) if hard != resource.RLIM_INFINITY else target
        resource.setrlimit(limit, (value, value))

    seccomp = ctypes.CDLL("libseccomp.so.2")
    seccomp.seccomp_init.argtypes = [ctypes.c_uint32]
    seccomp.seccomp_init.restype = ctypes.c_void_p
    seccomp.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    seccomp.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    seccomp.seccomp_load.argtypes = [ctypes.c_void_p]
    seccomp.seccomp_release.argtypes = [ctypes.c_void_p]
    context = seccomp.seccomp_init(0x7FFF0000)  # SCMP_ACT_ALLOW
    if not context:
        raise RuntimeError("Could not initialize parser restrictions.")
    try:
        for call in (b"socket", b"socketpair", b"connect", b"execve", b"execveat", b"fork", b"vfork",
                     b"clone", b"clone3", b"io_uring_setup", b"ptrace", b"process_vm_readv", b"process_vm_writev"):
            number = seccomp.seccomp_syscall_resolve_name(call)
            if seccomp.seccomp_rule_add(context, 0x00050000 | errno.EPERM, number, 0) != 0:
                raise RuntimeError("Could not add a parser restriction.")
        if seccomp.seccomp_load(context) != 0:
            raise RuntimeError("Could not apply parser restrictions.")
    finally:
        seccomp.seccomp_release(context)
    try:
        with socket.socket():
            pass
    except PermissionError:
        return
    raise RuntimeError("Parser networking restriction did not take effect.")
