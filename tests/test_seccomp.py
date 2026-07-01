"""Tests for seccomp filtering support."""

import sys

import pytest

# Skip all tests on non-Linux systems
pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="seccomp is Linux-only")


class TestSeccompAvailability:
    """Test seccomp availability detection."""

    def test_is_seccomp_available_returns_bool(self):
        """Test that is_seccomp_available returns a boolean."""
        from jinja2.seccomp import is_seccomp_available

        result = is_seccomp_available()
        assert isinstance(result, bool)

    def test_seccomp_mode_values(self):
        """Test that SeccompMode enum has correct values."""
        from jinja2.seccomp import SeccompMode

        assert SeccompMode.MINIMAL == 1
        assert SeccompMode.BROAD == 2


class TestSeccompModeAndSyscalls:
    """Test seccomp modes and syscall lists."""

    def test_minimal_syscalls_exist(self):
        """Test that MINIMAL mode syscalls can be retrieved."""
        from jinja2.seccomp import get_allowed_syscalls
        from jinja2.seccomp import SeccompMode

        syscalls = get_allowed_syscalls(SeccompMode.MINIMAL)
        assert isinstance(syscalls, list)
        assert len(syscalls) > 0
        # Should have essential syscalls
        assert "exit_group" in syscalls or "exit" in syscalls
        assert "read" in syscalls
        assert "write" in syscalls

    def test_broad_syscalls_exist(self):
        """Test that BROAD mode syscalls can be retrieved."""
        from jinja2.seccomp import get_allowed_syscalls
        from jinja2.seccomp import SeccompMode

        syscalls = get_allowed_syscalls(SeccompMode.BROAD)
        assert isinstance(syscalls, list)
        assert len(syscalls) > 0
        # BROAD should have more syscalls than MINIMAL
        minimal = get_allowed_syscalls(SeccompMode.MINIMAL)
        assert len(syscalls) >= len(minimal)

    def test_broad_includes_minimal(self):
        """Test that BROAD mode includes all MINIMAL syscalls."""
        from jinja2.seccomp import get_allowed_syscalls
        from jinja2.seccomp import SeccompMode

        minimal = set(get_allowed_syscalls(SeccompMode.MINIMAL))
        broad = set(get_allowed_syscalls(SeccompMode.BROAD))
        assert minimal.issubset(broad)


class TestSeccompErrorHandling:
    """Test seccomp error handling."""

    def test_seccomp_error_is_exception(self):
        """Test that SeccompError is an Exception."""
        from jinja2.seccomp import SeccompError

        assert issubclass(SeccompError, Exception)

    def test_seccomp_error_raised_on_import_failure(self):
        """Test that applying seccomp fails gracefully without libseccomp."""
        from jinja2.seccomp import apply_seccomp_filter
        from jinja2.seccomp import is_seccomp_available
        from jinja2.seccomp import SeccompError

        if not is_seccomp_available():
            with pytest.raises(SeccompError):
                apply_seccomp_filter()


class TestSandboxedEnvironmentSeccomp:
    """Test seccomp integration with SandboxedEnvironment."""

    def test_sandboxed_environment_has_seccomp_methods(self):
        """Test that SandboxedEnvironment has seccomp methods."""
        from jinja2.sandbox import SandboxedEnvironment

        assert hasattr(SandboxedEnvironment, "apply_seccomp_filter")
        assert hasattr(SandboxedEnvironment, "get_allowed_syscalls")
        assert callable(SandboxedEnvironment.apply_seccomp_filter)
        assert callable(SandboxedEnvironment.get_allowed_syscalls)

    def test_get_allowed_syscalls_via_environment(self):
        """Test getting allowed syscalls via SandboxedEnvironment."""
        from jinja2.sandbox import SandboxedEnvironment

        syscalls = SandboxedEnvironment.get_allowed_syscalls(1)  # MINIMAL
        assert isinstance(syscalls, list)
        assert len(syscalls) > 0

    def test_seccomp_fails_gracefully_without_libseccomp(self):
        """Test that applying seccomp fails with appropriate error."""
        from jinja2.exceptions import SecurityError
        from jinja2.sandbox import SandboxedEnvironment
        from jinja2.seccomp import is_seccomp_available

        if not is_seccomp_available():
            with pytest.raises(SecurityError):
                SandboxedEnvironment.apply_seccomp_filter(1)
