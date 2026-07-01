"""
Resource limits management for sandboxed template rendering.

This module provides utilities to enforce resource limits (memory, CPU time)
when rendering untrusted templates. This prevents denial-of-service attacks
where templates consume excessive system resources.

Example usage:

    from jinja2.sandbox import SandboxedEnvironment
    from jinja2.resource_limits import ResourceLimits

    # Create a limits object
    limits = ResourceLimits(
        memory_limit_mb=512,  # 512 MB
        cpu_time_seconds=10   # 10 seconds
    )

    # Apply limits before rendering
    with limits:
        env = SandboxedEnvironment()
        template = env.from_string("Hello {{ name }}!")
        print(template.render(name="World"))

    # Limits are automatically restored on exit

Note: Resource limits require Unix-like systems (Linux, macOS, etc.)
and use the resource module's setrlimit() function.
"""

import resource
import sys
import typing as t
from contextlib import contextmanager
from typing import Optional, Tuple

__all__ = [
    "ResourceLimits",
    "ResourceLimitError",
    "apply_resource_limits",
]


class ResourceLimitError(Exception):
    """Raised when resource limit operations fail."""

    pass


class ResourceLimits:
    """Context manager for enforcing resource limits during template rendering.

    This class provides a clean interface for setting and restoring resource
    limits around template rendering operations.

    Attributes:
        memory_limit_mb: Maximum virtual memory in MB (or None for unlimited).
        cpu_time_seconds: Maximum CPU time in seconds (or None for unlimited).
    """

    def __init__(
        self,
        memory_limit_mb: Optional[int] = None,
        cpu_time_seconds: Optional[int] = None,
    ):
        """Initialize resource limits.

        Args:
            memory_limit_mb: Maximum virtual memory in MB (or None).
            cpu_time_seconds: Maximum CPU time in seconds (or None).

        Raises:
            ValueError: If limits are negative or zero.
        """
        if memory_limit_mb is not None and memory_limit_mb <= 0:
            raise ValueError("memory_limit_mb must be positive")

        if cpu_time_seconds is not None and cpu_time_seconds <= 0:
            raise ValueError("cpu_time_seconds must be positive")

        self.memory_limit_mb = memory_limit_mb
        self.cpu_time_seconds = cpu_time_seconds

        # Store original limits for restoration
        self._original_memory_limit: Optional[Tuple[int, int]] = None
        self._original_cpu_limit: Optional[Tuple[int, int]] = None

    def __enter__(self) -> "ResourceLimits":
        """Enter context and apply resource limits."""
        self._apply_limits()
        return self

    def __exit__(self, exc_type: t.Any, exc_val: t.Any, exc_tb: t.Any) -> None:
        """Exit context and restore original limits."""
        self._restore_limits()

    def _apply_limits(self) -> None:
        """Apply the configured resource limits."""
        if sys.platform == "win32":
            raise ResourceLimitError("Resource limits are not supported on Windows")

        # Apply memory limit
        if self.memory_limit_mb is not None:
            try:
                memory_bytes = self.memory_limit_mb * 1024 * 1024
                soft, hard = resource.getrlimit(resource.RLIMIT_AS)
                self._original_memory_limit = (soft, hard)
                resource.setrlimit(resource.RLIMIT_AS, (memory_bytes, hard))
            except (OSError, ValueError) as e:
                raise ResourceLimitError(f"Failed to set memory limit: {e}")

        # Apply CPU time limit
        if self.cpu_time_seconds is not None:
            try:
                soft, hard = resource.getrlimit(resource.RLIMIT_CPU)
                self._original_cpu_limit = (soft, hard)
                resource.setrlimit(resource.RLIMIT_CPU, (self.cpu_time_seconds, hard))
            except (OSError, ValueError) as e:
                raise ResourceLimitError(f"Failed to set CPU time limit: {e}")

    def _restore_limits(self) -> None:
        """Restore the original resource limits."""
        if self._original_memory_limit is not None:
            try:
                soft, hard = self._original_memory_limit
                resource.setrlimit(resource.RLIMIT_AS, (soft, hard))
            except (OSError, ValueError):
                # Best effort restoration; don't raise
                pass

        if self._original_cpu_limit is not None:
            try:
                soft, hard = self._original_cpu_limit
                resource.setrlimit(resource.RLIMIT_CPU, (soft, hard))
            except (OSError, ValueError):
                # Best effort restoration; don't raise
                pass

    def apply(self) -> None:
        """Apply resource limits without using a context manager.

        This method applies the configured limits immediately. You must manually
        call restore() to restore the original limits, or use the class as a
        context manager (with statement) for automatic restoration.

        Raises:
            ResourceLimitError: If limits cannot be applied.
        """
        self._apply_limits()

    def restore(self) -> None:
        """Restore resource limits.

        This is called automatically when using the context manager.
        Call this manually if you used apply() instead of the context manager.
        """
        self._restore_limits()

    def __repr__(self) -> str:
        """Return string representation."""
        return (
            f"ResourceLimits(memory_limit_mb={self.memory_limit_mb}, "
            f"cpu_time_seconds={self.cpu_time_seconds})"
        )


@contextmanager
def apply_resource_limits(
    memory_limit_mb: Optional[int] = None,
    cpu_time_seconds: Optional[int] = None,
) -> t.Iterator[None]:
    """Context manager to temporarily apply resource limits.

    Args:
        memory_limit_mb: Maximum virtual memory in MB (or None for unlimited).
        cpu_time_seconds: Maximum CPU time in seconds (or None for unlimited).

    Raises:
        ResourceLimitError: If limits cannot be applied.

    Example:
        >>> from jinja2.resource_limits import apply_resource_limits
        >>> from jinja2.sandbox import SandboxedEnvironment
        >>> with apply_resource_limits(memory_limit_mb=256, cpu_time_seconds=5):
        ...     env = SandboxedEnvironment()
        ...     template = env.from_string("{{ range(1000) | list }}")
        ...     result = template.render()
    """
    limits = ResourceLimits(memory_limit_mb, cpu_time_seconds)
    with limits:
        yield


def get_current_limits() -> Tuple[Optional[int], Optional[int]]:
    """Get current resource limits.

    Returns:
        Tuple of (memory_limit_mb, cpu_time_seconds), or None for unlimited.
    """
    if sys.platform == "win32":
        return (None, None)

    try:
        soft_mem, hard_mem = resource.getrlimit(resource.RLIMIT_AS)
        soft_cpu, hard_cpu = resource.getrlimit(resource.RLIMIT_CPU)

        # Convert to user-friendly units
        memory_mb = soft_mem // (1024 * 1024) if soft_mem != resource.RLIM_INFINITY else None
        cpu_seconds = soft_cpu if soft_cpu != resource.RLIM_INFINITY else None

        return (memory_mb, cpu_seconds)
    except (OSError, AttributeError):
        return (None, None)
