"""Path sandboxing for jinja2 templates.

Restricts which filesystem paths templates can read from or write to.
This is a security layer preventing unauthorized file access.

Example usage::

    from jinja2 import Environment
    from jinja2.path_sandbox import PathPolicy

    # Create a policy restricting file access
    policy = PathPolicy()
    policy.add_read_path("/var/templates")
    policy.add_write_path("/tmp/output")

    # Use with sandboxed environment
    env = SandboxedEnvironment(path_policy=policy)
"""

import logging
import os
import typing as t
from pathlib import Path

log = logging.getLogger(__name__)


class PathSandboxError(Exception):
    """Raised when path sandboxing blocks file access."""

    pass


class PathPolicy:
    """Configuration for allowed file access paths.

    By default, no paths are allowed. Paths must be explicitly
    whitelisted for reading or writing.

    Attributes:
        read_paths: List of allowed paths for reading files.
        write_paths: List of allowed paths for writing files.
        allow_symlinks: Whether to follow symlinks (default False).
    """

    def __init__(
        self,
        read_paths: t.Optional[t.List[str]] = None,
        write_paths: t.Optional[t.List[str]] = None,
        allow_symlinks: bool = False,
    ) -> None:
        """Initialize a path policy.

        Args:
            read_paths: Initial list of allowed read paths.
            write_paths: Initial list of allowed write paths.
            allow_symlinks: Whether to allow symlink following.
        """
        self.read_paths: t.List[str] = read_paths or []
        self.write_paths: t.List[str] = write_paths or []
        self.allow_symlinks = allow_symlinks

    def add_read_path(self, path: str) -> "PathPolicy":
        """Add an allowed read path.

        Args:
            path: Absolute or relative filesystem path.

        Returns:
            self for method chaining.

        Raises:
            ValueError: If path is invalid.
        """
        _validate_path_string(path)
        self.read_paths.append(path)
        return self

    def add_write_path(self, path: str) -> "PathPolicy":
        """Add an allowed write path.

        Args:
            path: Absolute or relative filesystem path.

        Returns:
            self for method chaining.

        Raises:
            ValueError: If path is invalid.
        """
        _validate_path_string(path)
        self.write_paths.append(path)
        return self

    def set_allow_symlinks(self, allow: bool = True) -> "PathPolicy":
        """Configure symlink following behavior.

        Args:
            allow: Whether to allow symlinks (default False).

        Returns:
            self for method chaining.
        """
        self.allow_symlinks = allow
        return self

    def validate(self) -> None:
        """Validate the policy for consistency.

        Raises:
            ValueError: If policy is invalid.
        """
        if not self.read_paths and not self.write_paths:
            # Empty policy is allowed; it means no file access permitted
            return

        for path in self.read_paths:
            _validate_path_string(path)

        for path in self.write_paths:
            _validate_path_string(path)

        log.debug(
            "path_policy: %d read paths, %d write paths, symlinks=%s",
            len(self.read_paths),
            len(self.write_paths),
            self.allow_symlinks,
        )

    def __repr__(self) -> str:
        return (
            f"PathPolicy(read={len(self.read_paths)}, write={len(self.write_paths)}, "
            f"symlinks={self.allow_symlinks})"
        )


def _validate_path_string(path: str) -> None:
    """Validate a single path string.

    Args:
        path: The path to validate.

    Raises:
        ValueError: If path is invalid.
    """
    if not path:
        raise ValueError("path cannot be empty")

    if "\0" in path:
        raise ValueError("path cannot contain null bytes")

    if ".." in path:
        log.warning(
            "path contains '..': %s; be aware this could allow directory traversal",
            path,
        )


def validate_read_path(
    file_path: str,
    policy: t.Optional[PathPolicy],
) -> None:
    """Check if a path is allowed for reading.

    Args:
        file_path: The path to check.
        policy: The PathPolicy to validate against.

    Raises:
        PathSandboxError: If the path is not allowed.
    """
    if policy is None:
        raise PathSandboxError(
            "path sandboxing disabled; no file access allowed"
        )

    if not policy.read_paths:
        raise PathSandboxError("no read paths allowed")

    _check_path_in_whitelist(file_path, policy.read_paths, policy.allow_symlinks)


def validate_write_path(
    file_path: str,
    policy: t.Optional[PathPolicy],
) -> None:
    """Check if a path is allowed for writing.

    Args:
        file_path: The path to check.
        policy: The PathPolicy to validate against.

    Raises:
        PathSandboxError: If the path is not allowed.
    """
    if policy is None:
        raise PathSandboxError(
            "path sandboxing disabled; no file access allowed"
        )

    if not policy.write_paths:
        raise PathSandboxError("no write paths allowed")

    _check_path_in_whitelist(file_path, policy.write_paths, policy.allow_symlinks)


def _check_path_in_whitelist(
    file_path: str,
    allowed_paths: t.List[str],
    allow_symlinks: bool,
) -> None:
    """Check if a path is in the whitelist.

    Args:
        file_path: The path to check.
        allowed_paths: List of allowed paths.
        allow_symlinks: Whether to allow symlinks.

    Raises:
        PathSandboxError: If the path is outside the whitelist.
    """
    path_obj = Path(file_path)

    # If symlinks are not allowed, check if the path is a symlink
    if not allow_symlinks:
        try:
            if path_obj.is_symlink():
                raise PathSandboxError(
                    f"symlink access denied: {file_path}; "
                    "set allow_symlinks(True) to permit"
                )
        except (OSError, RuntimeError):
            # Path might not exist yet (for write paths), or permission denied
            pass

    # Try to resolve the path
    canonical = None
    try:
        if allow_symlinks:
            # If symlinks allowed, resolve them
            canonical = path_obj.resolve()
        else:
            # If symlinks not allowed, manually resolve without following symlinks
            canonical = _resolve_path_without_symlinks(path_obj)
    except (OSError, RuntimeError):
        # If we can't resolve, it might not exist yet (for write paths)
        # Do a simple string-based prefix check as fallback
        canonical = None

    if canonical:
        # Check if the canonical path is under any allowed directory
        for allowed in allowed_paths:
            allowed_obj = Path(allowed)
            try:
                if allow_symlinks:
                    allowed_canonical = allowed_obj.resolve()
                else:
                    allowed_canonical = _resolve_path_without_symlinks(allowed_obj)
            except (OSError, RuntimeError):
                allowed_canonical = None

            if allowed_canonical and _is_subpath(canonical, allowed_canonical):
                log.debug("path allowed: %s", file_path)
                return
        
        raise PathSandboxError(
            f"path outside whitelist: {file_path} "
            f"(canonical: {canonical})"
        )
    else:
        # Fallback: string-based prefix check
        for allowed in allowed_paths:
            if file_path.startswith(allowed):
                log.debug("path allowed (prefix match): %s", file_path)
                return

        raise PathSandboxError(
            f"path outside whitelist and cannot verify: {file_path}"
        )


def _resolve_path_without_symlinks(path: Path) -> Path:
    """Resolve a path without following symlinks.

    Manually walks the path components and resolves ".." entries
    without using resolve() which would follow symlinks.

    Args:
        path: The path to resolve.

    Returns:
        The resolved path.
    """
    parts = []
    for part in path.parts:
        if part == "..":
            if parts and parts[-1] != "/":
                parts.pop()
        elif part != "." and part != "/":
            parts.append(part)
        elif part == "/":
            parts = ["/"]

    return Path(*parts) if parts else Path(".")


def _is_subpath(child: Path, parent: Path) -> bool:
    """Check if child is under parent path.

    Args:
        child: The potential child path.
        parent: The potential parent path.

    Returns:
        True if child is under parent, False otherwise.
    """
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False
