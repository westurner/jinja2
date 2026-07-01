"""
Seccomp (secure computing mode) support for restricting system calls.

This module provides seccomp filtering to restrict which system calls
templates can invoke. It works on Linux systems with seccomp support.

Example usage:

    from jinja2.sandbox import SandboxedEnvironment
    from jinja2.seccomp import apply_seccomp_filter, SeccompMode

    # Apply minimal seccomp filter (essential syscalls only)
    apply_seccomp_filter(SeccompMode.MINIMAL)

    # Now create a sandboxed environment
    env = SandboxedEnvironment()
    template = env.from_string("Hello {{ name }}!")
    print(template.render(name="World"))

Note: Seccomp filtering is a Linux-specific feature that terminates
the process on denied system calls. Use in conjunction with other
security measures as part of a defense-in-depth strategy.
"""

import sys
import typing as t
from ctypes import (
    CDLL,
    POINTER,
    Structure,
    c_uint,
    c_int,
    c_ulong,
    c_char_p,
    get_errno,
)
from enum import IntEnum
from typing import List, Optional

__all__ = [
    "SeccompMode",
    "apply_seccomp_filter",
    "SeccompError",
    "is_seccomp_available",
]


class SeccompMode(IntEnum):
    """Seccomp filtering modes."""

    MINIMAL = 1
    """Minimal mode: Allow only essential syscalls for template rendering."""

    BROAD = 2
    """Broad mode: Allow additional syscalls for compatibility."""


class SeccompError(Exception):
    """Raised when seccomp filtering fails or is not available."""

    pass


# Linux syscall numbers (x86-64)
_SYSCALL_NUMBERS: t.Dict[str, int] = {
    "read": 0,
    "write": 1,
    "open": 2,
    "close": 3,
    "stat": 4,
    "fstat": 5,
    "lstat": 6,
    "poll": 7,
    "lseek": 8,
    "mmap": 9,
    "mprotect": 10,
    "munmap": 11,
    "brk": 12,
    "rt_sigaction": 13,
    "rt_sigprocmask": 14,
    "rt_sigpending": 127,
    "rt_sigtimedwait": 128,
    "rt_sigaction": 13,
    "rt_sigprocmask": 14,
    "rt_sigpending": 127,
    "rt_sigtimedwait": 128,
    "rt_sigqueueinfo": 129,
    "rt_sigsuspend": 130,
    "sigaltstack": 131,
    "utime": 132,
    "mknod": 133,
    "uselib": 134,
    "personality": 135,
    "ustat": 136,
    "statfs": 137,
    "fstatfs": 138,
    "sysfs": 139,
    "getpriority": 140,
    "setpriority": 141,
    "sched_setparam": 142,
    "sched_getparam": 143,
    "sched_setscheduler": 144,
    "sched_getscheduler": 145,
    "sched_get_priority_max": 146,
    "sched_get_priority_min": 147,
    "sched_rr_get_interval": 148,
    "mlock": 149,
    "munlock": 150,
    "mlockall": 151,
    "munlockall": 152,
    "vhangup": 153,
    "modify_ldt": 154,
    "pivot_root": 155,
    "_sysctl": 156,
    "prctl": 157,
    "arch_prctl": 158,
    "adjtimex": 159,
    "setrlimit": 160,
    "chroot": 161,
    "sync": 162,
    "acct": 163,
    "settimeofday": 164,
    "mount": 165,
    "umount2": 166,
    "swapon": 167,
    "swapoff": 168,
    "reboot": 169,
    "sethostname": 170,
    "setdomainname": 171,
    "iopl": 172,
    "ioperm": 173,
    "create_module": 174,
    "init_module": 175,
    "delete_module": 176,
    "get_kernel_syms": 177,
    "query_module": 178,
    "quotactl": 179,
    "nfsservctl": 180,
    "getpmsg": 181,
    "putpmsg": 182,
    "afs_syscall": 183,
    "tuxcall": 184,
    "security": 185,
    "gettid": 186,
    "readahead": 187,
    "setxattr": 188,
    "lsetxattr": 189,
    "fsetxattr": 190,
    "getxattr": 191,
    "lgetxattr": 192,
    "fgetxattr": 193,
    "listxattr": 194,
    "llistxattr": 195,
    "flistxattr": 196,
    "removexattr": 197,
    "lremovexattr": 198,
    "fremovexattr": 199,
    "tkill": 200,
    "time": 201,
    "futex": 202,
    "sched_setaffinity": 203,
    "sched_getaffinity": 204,
    "set_thread_area": 205,
    "io_setup": 206,
    "io_destroy": 207,
    "io_getevents": 208,
    "io_submit": 209,
    "io_cancel": 210,
    "get_thread_area": 211,
    "lookup_dcookie": 212,
    "epoll_create": 213,
    "epoll_ctl_old": 214,
    "epoll_wait_old": 215,
    "remap_file_pages": 216,
    "getdents64": 217,
    "set_tid_address": 218,
    "restart_syscall": 219,
    "semtimedop": 220,
    "fadvise64": 221,
    "timer_create": 222,
    "timer_settime": 223,
    "timer_gettime": 224,
    "timer_getoverrun": 225,
    "timer_delete": 226,
    "clock_settime": 227,
    "clock_gettime": 228,
    "clock_getres": 229,
    "clock_nanosleep": 230,
    "exit_group": 231,
    "epoll_wait": 232,
    "epoll_ctl": 233,
    "tgkill": 234,
    "utimes": 235,
    "vserver": 236,
    "mbind": 237,
    "set_mempolicy": 238,
    "get_mempolicy": 239,
    "mq_open": 240,
    "mq_unlink": 241,
    "mq_timedsend": 242,
    "mq_timedreceive": 243,
    "mq_notify": 244,
    "mq_getsetattr": 245,
    "kexec_load": 246,
    "waitid": 247,
    "add_key": 248,
    "request_key": 249,
    "keyctl": 250,
    "ioprio_set": 251,
    "ioprio_get": 252,
    "inotify_init": 253,
    "inotify_add_watch": 254,
    "inotify_rm_watch": 255,
    "migrate_pages": 256,
    "openat": 257,
    "mkdirat": 258,
    "mknodat": 259,
    "fchownat": 260,
    "futimesat": 261,
    "newfstatat": 262,
    "unlinkat": 263,
    "renameat": 264,
    "linkat": 265,
    "symlinkat": 266,
    "readlinkat": 267,
    "fchmodat": 268,
    "faccessat": 269,
    "pselect6": 270,
    "ppoll": 271,
    "unshare": 272,
    "set_robust_list": 273,
    "get_robust_list": 274,
    "splice": 275,
    "tee": 276,
    "sync_file_range": 277,
    "vmsplice": 278,
    "move_pages": 279,
    "utimensat": 280,
    "epoll_pwait": 281,
    "signalfd": 282,
    "timerfd_create": 283,
    "eventfd": 284,
    "fallocate": 285,
    "timerfd_settime": 286,
    "timerfd_gettime": 287,
    "accept4": 288,
    "signalfd4": 289,
    "eventfd2": 290,
    "epoll_create1": 291,
    "dup3": 292,
    "pipe2": 293,
    "inotify_init1": 294,
    "preadv": 295,
    "pwritev": 296,
    "rt_tgsigqueueinfo": 297,
    "perf_event_open": 298,
    "recvmmsg": 299,
    "fanotify_init": 300,
    "fanotify_mark": 301,
    "prlimit64": 302,
    "name_to_handle_at": 303,
    "open_by_handle_at": 304,
    "clock_adjtime": 305,
    "syncfs": 306,
    "sendmmsg": 307,
    "setns": 308,
    "getcpu": 309,
    "process_vm_readv": 310,
    "process_vm_writev": 311,
    "kcmp": 312,
    "finit_module": 313,
    "sched_setattr": 314,
    "sched_getattr": 315,
    "renameat2": 316,
    "seccomp": 317,
    "getrandom": 318,
    "memfd_create": 319,
    "kexec_file_load": 320,
    "bpf": 321,
}

# Minimal syscalls needed for template rendering
_MINIMAL_SYSCALLS = [
    "read",
    "write",
    "mmap",
    "mprotect",
    "munmap",
    "brk",
    "rt_sigaction",
    "rt_sigprocmask",
    "rt_sigpending",
    "exit_group",
    "exit",
    "getrandom",
    "ioctl",
    "fcntl",
    "uname",
    "arch_prctl",
    "set_thread_area",
    "get_thread_area",
    "getpid",
    "gettid",
    "getuid",
    "getgid",
    "geteuid",
    "getegid",
    "getppid",
    "getpgrp",
]

# Additional syscalls for broad mode
_BROAD_SYSCALLS = _MINIMAL_SYSCALLS + [
    "open",
    "openat",
    "close",
    "stat",
    "fstat",
    "lstat",
    "newfstatat",
    "lseek",
    "poll",
    "epoll_create1",
    "epoll_ctl",
    "epoll_wait",
    "epoll_pwait",
    "select",
    "pselect6",
    "ppoll",
    "fadvise64",
    "futex",
    "clock_gettime",
    "clock_getres",
    "clock_nanosleep",
    "time",
    "access",
    "faccessat",
    "readlink",
    "readlinkat",
    "getcwd",
    "chdir",
    "fchdir",
    "statfs",
    "fstatfs",
    "mkdir",
    "mkdirat",
    "rmdir",
    "dup",
    "dup2",
    "dup3",
    "pipe",
    "pipe2",
]


def is_seccomp_available() -> bool:
    """Check if seccomp filtering is available on this system.

    Returns:
        True if seccomp is available, False otherwise.
    """
    if sys.platform != "linux":
        return False

    try:
        # Try to import libseccomp bindings
        _get_libseccomp()
        return True
    except (OSError, SeccompError):
        return False


def _get_libseccomp() -> CDLL:
    """Get libseccomp library handle.

    Returns:
        CDLL handle for libseccomp.

    Raises:
        SeccompError: If libseccomp is not available.
    """
    try:
        return CDLL("libseccomp.so.2")
    except OSError:
        try:
            return CDLL("libseccomp.so")
        except OSError:
            raise SeccompError(
                "libseccomp is not installed. "
                "Install it with: apt install libseccomp2 libseccomp-dev"
            )


def apply_seccomp_filter(mode: SeccompMode = SeccompMode.MINIMAL) -> None:
    """Apply a seccomp filter to restrict system calls.

    This function applies a seccomp filter that restricts which system calls
    the current process and all its threads can invoke. On a denied system
    call, the process is terminated.

    Args:
        mode: The filtering mode (MINIMAL or BROAD).

    Raises:
        SeccompError: If seccomp filtering is not available or fails.

    Example:
        >>> from jinja2.seccomp import apply_seccomp_filter, SeccompMode
        >>> apply_seccomp_filter(SeccompMode.MINIMAL)
        >>> # Now the process is restricted to minimal syscalls
    """
    if sys.platform != "linux":
        raise SeccompError("Seccomp filtering is only available on Linux")

    if not is_seccomp_available():
        raise SeccompError(
            "Seccomp is not available. "
            "Install libseccomp: apt install libseccomp2 libseccomp-dev"
        )

    try:
        lib = _get_libseccomp()

        # Define function signatures
        lib.seccomp_init.argtypes = [c_uint]
        lib.seccomp_init.restype = c_void_p

        lib.seccomp_rule_add.argtypes = [c_void_p, c_uint, c_int, c_uint]
        lib.seccomp_rule_add.restype = c_int

        lib.seccomp_load.argtypes = [c_void_p]
        lib.seccomp_load.restype = c_int

        lib.seccomp_release.argtypes = [c_void_p]
        lib.seccomp_release.restype = c_int

        # SCMP_ACT_ALLOW = 0x7fff0000
        SCMP_ACT_ALLOW = 0x7FFF0000
        # SCMP_ACT_KILL = 0x00000000
        SCMP_ACT_KILL = 0x00000000

        # Select syscalls based on mode
        if mode == SeccompMode.MINIMAL:
            allowed_syscalls = _MINIMAL_SYSCALLS
        else:
            allowed_syscalls = _BROAD_SYSCALLS

        # Initialize seccomp context (default action: KILL)
        ctx = lib.seccomp_init(SCMP_ACT_KILL)
        if not ctx:
            raise SeccompError("Failed to initialize seccomp context")

        try:
            # Add rules to allow specific syscalls
            for syscall_name in allowed_syscalls:
                syscall_num = _SYSCALL_NUMBERS.get(syscall_name)
                if syscall_num is None:
                    # Skip unknown syscalls
                    continue

                ret = lib.seccomp_rule_add(ctx, SCMP_ACT_ALLOW, syscall_num, 0)
                if ret < 0:
                    raise SeccompError(
                        f"Failed to add seccomp rule for {syscall_name}: {ret}"
                    )

            # Load the seccomp filter
            ret = lib.seccomp_load(ctx)
            if ret < 0:
                raise SeccompError(f"Failed to load seccomp filter: {ret}")
        finally:
            # Clean up the context
            lib.seccomp_release(ctx)

    except SeccompError:
        raise
    except Exception as e:
        raise SeccompError(f"Seccomp initialization failed: {e}")


def get_allowed_syscalls(mode: SeccompMode) -> List[str]:
    """Get the list of allowed syscalls for a given mode.

    Args:
        mode: The filtering mode (MINIMAL or BROAD).

    Returns:
        List of allowed syscall names.
    """
    if mode == SeccompMode.MINIMAL:
        return list(_MINIMAL_SYSCALLS)
    else:
        return list(_BROAD_SYSCALLS)
