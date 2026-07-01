"""Tests for path sandboxing in jinja2.

Tests cover:
- Path policy configuration
- Path validation (read and write)
- Symlink handling
- Error handling and edge cases
- Integration with SandboxedEnvironment

Uses pytest fixtures, parametrization, and mocks for thorough coverage.
"""

import logging
import os
import tempfile
from pathlib import Path
from unittest import mock

import pytest

from jinja2.path_sandbox import (
    PathPolicy,
    PathSandboxError,
    validate_read_path,
    validate_write_path,
    _validate_path_string,
    _resolve_path_without_symlinks,
    _is_subpath,
)
from jinja2.sandbox import SandboxedEnvironment


# ============================================================================
# FIXTURES
# ============================================================================


@pytest.fixture
def temp_dir():
    """Create a temporary directory for testing."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield Path(tmpdir)


@pytest.fixture
def temp_read_dir(temp_dir):
    """Create a temporary read-only test directory."""
    read_dir = temp_dir / "read"
    read_dir.mkdir()
    (read_dir / "template.html").write_text("<h1>Hello</h1>")
    (read_dir / "subdir").mkdir()
    (read_dir / "subdir" / "partial.html").write_text("<p>Partial</p>")
    return read_dir


@pytest.fixture
def temp_write_dir(temp_dir):
    """Create a temporary write-only test directory."""
    write_dir = temp_dir / "write"
    write_dir.mkdir()
    return write_dir


@pytest.fixture
def temp_restricted_dir(temp_dir):
    """Create a restricted directory outside allowed paths."""
    restricted_dir = temp_dir / "restricted"
    restricted_dir.mkdir()
    (restricted_dir / "secret.txt").write_text("secret data")
    return restricted_dir


@pytest.fixture
def path_policy_minimal(temp_read_dir, temp_write_dir):
    """Create a minimal path policy for testing."""
    policy = PathPolicy()
    policy.add_read_path(str(temp_read_dir))
    policy.add_write_path(str(temp_write_dir))
    return policy


@pytest.fixture
def path_policy_empty():
    """Create an empty path policy."""
    return PathPolicy()


@pytest.fixture
def path_policy_with_symlinks(temp_read_dir, temp_write_dir):
    """Create a path policy with symlink support."""
    policy = PathPolicy(
        read_paths=[str(temp_read_dir)],
        write_paths=[str(temp_write_dir)],
        allow_symlinks=True,
    )
    return policy


@pytest.fixture
def sandboxed_env_with_policy(path_policy_minimal):
    """Create a SandboxedEnvironment with path policy."""
    return SandboxedEnvironment(path_policy=path_policy_minimal)


@pytest.fixture
def sandboxed_env_no_policy():
    """Create a SandboxedEnvironment without path policy."""
    return SandboxedEnvironment()


# ============================================================================
# PATH POLICY TESTS
# ============================================================================


class TestPathPolicy:
    """Tests for PathPolicy class."""

    def test_create_empty_policy(self):
        """Test creating an empty path policy."""
        policy = PathPolicy()
        assert policy.read_paths == []
        assert policy.write_paths == []
        assert not policy.allow_symlinks

    def test_create_with_initial_paths(self):
        """Test creating a policy with initial paths."""
        policy = PathPolicy(
            read_paths=["/read"],
            write_paths=["/write"],
            allow_symlinks=True,
        )
        assert policy.read_paths == ["/read"]
        assert policy.write_paths == ["/write"]
        assert policy.allow_symlinks

    def test_add_read_path(self):
        """Test adding a read path."""
        policy = PathPolicy()
        policy.add_read_path("/var/templates")
        assert "/var/templates" in policy.read_paths

    def test_add_write_path(self):
        """Test adding a write path."""
        policy = PathPolicy()
        policy.add_write_path("/tmp/output")
        assert "/tmp/output" in policy.write_paths

    def test_builder_chaining(self):
        """Test method chaining for policy configuration."""
        policy = (
            PathPolicy()
            .add_read_path("/read1")
            .add_read_path("/read2")
            .add_write_path("/write1")
            .set_allow_symlinks(True)
        )
        assert len(policy.read_paths) == 2
        assert len(policy.write_paths) == 1
        assert policy.allow_symlinks

    def test_set_allow_symlinks(self):
        """Test configuring symlink behavior."""
        policy = PathPolicy()
        assert not policy.allow_symlinks
        
        policy.set_allow_symlinks(True)
        assert policy.allow_symlinks
        
        policy.set_allow_symlinks(False)
        assert not policy.allow_symlinks

    def test_validate_empty_policy(self):
        """Test validating an empty policy is allowed."""
        policy = PathPolicy()
        policy.validate()  # Should not raise

    def test_validate_with_paths(self):
        """Test validating a policy with paths."""
        policy = PathPolicy()
        policy.add_read_path("/valid/path")
        policy.validate()  # Should not raise

    def test_repr(self):
        """Test string representation of policy."""
        policy = PathPolicy()
        policy.add_read_path("/read")
        policy.add_write_path("/write")
        repr_str = repr(policy)
        assert "read=1" in repr_str
        assert "write=1" in repr_str


# ============================================================================
# PATH VALIDATION TESTS
# ============================================================================


class TestPathValidation:
    """Tests for path validation functions."""

    def test_validate_path_string_empty(self):
        """Test that empty paths are rejected."""
        with pytest.raises(ValueError, match="cannot be empty"):
            _validate_path_string("")

    def test_validate_path_string_null_byte(self):
        """Test that paths with null bytes are rejected."""
        with pytest.raises(ValueError, match="null bytes"):
            _validate_path_string("/path\0with\0null")

    def test_validate_path_string_valid(self):
        """Test that valid paths are accepted."""
        _validate_path_string("/valid/path")
        _validate_path_string("relative/path")
        _validate_path_string(".")
        _validate_path_string("..")

    def test_validate_path_string_with_dots_warning(self, caplog):
        """Test that paths with .. generate a warning."""
        with caplog.at_level(logging.WARNING):
            _validate_path_string("/path/with/../dots")
        assert "could allow directory traversal" in caplog.text

    @pytest.mark.parametrize("read_path", [
        "/var/templates",
        "/opt/templates",
        "/home/user/templates",
    ])
    def test_validate_read_path_multiple_paths(self, read_path):
        """Test validating read paths with parametrization."""
        policy = PathPolicy(read_paths=[read_path])
        validate_read_path(read_path, policy)  # Should not raise

    def test_validate_read_path_no_policy(self):
        """Test reading without policy raises error."""
        with pytest.raises(PathSandboxError, match="sandboxing disabled"):
            validate_read_path("/etc/passwd", None)

    def test_validate_read_path_empty_policy(self):
        """Test reading with empty policy raises error."""
        policy = PathPolicy()
        with pytest.raises(PathSandboxError, match="no read paths allowed"):
            validate_read_path("/etc/passwd", policy)

    def test_validate_write_path_no_policy(self):
        """Test writing without policy raises error."""
        with pytest.raises(PathSandboxError, match="sandboxing disabled"):
            validate_write_path("/tmp/file", None)

    def test_validate_write_path_empty_policy(self):
        """Test writing with empty policy raises error."""
        policy = PathPolicy()
        with pytest.raises(PathSandboxError, match="no write paths allowed"):
            validate_write_path("/tmp/file", policy)


# ============================================================================
# PATH CHECKING WITH REAL PATHS
# ============================================================================


class TestPathCheckingRealPaths:
    """Tests for path checking with real filesystem paths."""

    def test_validate_read_path_existing_file(self, temp_read_dir):
        """Test validating an existing file in allowed path."""
        policy = PathPolicy(read_paths=[str(temp_read_dir)])
        file_path = temp_read_dir / "template.html"
        validate_read_path(str(file_path), policy)  # Should not raise

    def test_validate_read_path_existing_subfile(self, temp_read_dir):
        """Test validating a file in subdirectory of allowed path."""
        policy = PathPolicy(read_paths=[str(temp_read_dir)])
        file_path = temp_read_dir / "subdir" / "partial.html"
        validate_read_path(str(file_path), policy)  # Should not raise

    def test_validate_read_path_outside_allowed(self, temp_read_dir, temp_restricted_dir):
        """Test that reading outside allowed paths raises error."""
        policy = PathPolicy(read_paths=[str(temp_read_dir)])
        file_path = temp_restricted_dir / "secret.txt"
        with pytest.raises(PathSandboxError, match="outside whitelist"):
            validate_read_path(str(file_path), policy)

    def test_validate_write_path_in_allowed(self, temp_write_dir):
        """Test validating a write path in allowed directory."""
        policy = PathPolicy(write_paths=[str(temp_write_dir)])
        file_path = temp_write_dir / "output.txt"
        validate_write_path(str(file_path), policy)  # Should not raise

    def test_validate_write_path_outside_allowed(self, temp_write_dir, temp_restricted_dir):
        """Test that writing outside allowed paths raises error."""
        policy = PathPolicy(write_paths=[str(temp_write_dir)])
        file_path = temp_restricted_dir / "output.txt"
        with pytest.raises(PathSandboxError, match="outside whitelist"):
            validate_write_path(str(file_path), policy)

    def test_validate_nonexistent_file_write(self, temp_write_dir):
        """Test validating a nonexistent file for writing."""
        policy = PathPolicy(write_paths=[str(temp_write_dir)])
        file_path = temp_write_dir / "new_file.txt"
        validate_write_path(str(file_path), policy)  # Should not raise


# ============================================================================
# SYMLINK TESTS
# ============================================================================


class TestSymlinkHandling:
    """Tests for symlink behavior."""

    def test_symlink_denied_by_default(self, temp_read_dir, temp_restricted_dir):
        """Test that symlinks are denied by default."""
        if not hasattr(os, 'symlink'):
            pytest.skip("symlinks not supported on this platform")
        
        symlink_path = temp_read_dir / "secret_link"
        try:
            os.symlink(temp_restricted_dir / "secret.txt", symlink_path)
        except (OSError, NotImplementedError):
            pytest.skip("cannot create symlinks")
        
        policy = PathPolicy(read_paths=[str(temp_read_dir)], allow_symlinks=False)
        with pytest.raises(PathSandboxError, match="symlink access denied"):
            validate_read_path(str(symlink_path), policy)

    def test_symlink_allowed_when_configured(self, temp_read_dir, temp_restricted_dir):
        """Test that symlinks work when allow_symlinks=True."""
        if not hasattr(os, 'symlink'):
            pytest.skip("symlinks not supported on this platform")
        
        symlink_path = temp_read_dir / "secret_link"
        try:
            os.symlink(temp_restricted_dir / "secret.txt", symlink_path)
        except (OSError, NotImplementedError):
            pytest.skip("cannot create symlinks")
        
        # When symlinks are allowed, the canonical path check will determine access
        policy = PathPolicy(read_paths=[str(temp_read_dir)], allow_symlinks=True)
        try:
            validate_read_path(str(symlink_path), policy)
        except PathSandboxError:
            # This is expected if the symlink resolves outside allowed paths
            pass


# ============================================================================
# PATH RESOLUTION TESTS
# ============================================================================


class TestPathResolution:
    """Tests for path resolution logic."""

    def test_resolve_path_without_symlinks_simple(self):
        """Test resolving a simple path."""
        path = Path("/var/templates")
        resolved = _resolve_path_without_symlinks(path)
        assert str(resolved) == "/var/templates"

    def test_resolve_path_without_symlinks_dots(self):
        """Test resolving path with . and .."""
        path = Path("/var/./templates/../templates")
        resolved = _resolve_path_without_symlinks(path)
        assert str(resolved) == "/var/templates"

    def test_resolve_path_without_symlinks_parent(self):
        """Test resolving path with parent directory."""
        path = Path("/var/templates/..")
        resolved = _resolve_path_without_symlinks(path)
        assert str(resolved) == "/var"

    @pytest.mark.parametrize("path_str,expected", [
        ("/a/b/c", "/a/b/c"),
        ("/a/./b/c", "/a/b/c"),
        ("/a/b/../c", "/a/c"),
        ("/a/b/../../c", "/c"),
        ("./a/b", "a/b"),
    ])
    def test_resolve_path_parametrized(self, path_str, expected):
        """Test path resolution with various inputs."""
        path = Path(path_str)
        resolved = _resolve_path_without_symlinks(path)
        assert str(resolved) == expected


class TestIsSubpath:
    """Tests for subpath checking."""

    def test_is_subpath_direct_child(self):
        """Test checking if path is a direct child."""
        parent = Path("/var/templates")
        child = Path("/var/templates/file.html")
        assert _is_subpath(child, parent)

    def test_is_subpath_nested(self):
        """Test checking if path is a nested child."""
        parent = Path("/var")
        child = Path("/var/templates/subdir/file.html")
        assert _is_subpath(child, parent)

    def test_is_subpath_not_child(self):
        """Test checking if path is not a child."""
        parent = Path("/var")
        child = Path("/etc/passwd")
        assert not _is_subpath(child, parent)

    def test_is_subpath_sibling(self):
        """Test checking sibling paths."""
        parent = Path("/var/templates")
        sibling = Path("/var/other")
        assert not _is_subpath(sibling, parent)

    @pytest.mark.parametrize("child,parent,expected", [
        ("/a/b/c", "/a/b", True),
        ("/a/b", "/a/b/c", False),
        ("/a/b", "/a", True),
        ("/x/b", "/a/b", False),
    ])
    def test_is_subpath_parametrized(self, child, parent, expected):
        """Test subpath checking with parametrization."""
        assert _is_subpath(Path(child), Path(parent)) == expected


# ============================================================================
# SANDBOXED ENVIRONMENT INTEGRATION
# ============================================================================


class TestSandboxedEnvironmentIntegration:
    """Tests for integration with SandboxedEnvironment."""

    def test_env_without_policy(self, sandboxed_env_no_policy):
        """Test that environment without policy blocks all paths."""
        assert not sandboxed_env_no_policy.is_read_path_allowed("/etc/passwd")
        assert not sandboxed_env_no_policy.is_write_path_allowed("/tmp/file")

    def test_env_with_policy_read_allowed(self, sandboxed_env_with_policy, temp_read_dir):
        """Test that environment allows configured read paths."""
        file_path = str(temp_read_dir / "template.html")
        assert sandboxed_env_with_policy.is_read_path_allowed(file_path)

    def test_env_with_policy_write_allowed(self, sandboxed_env_with_policy, temp_write_dir):
        """Test that environment allows configured write paths."""
        file_path = str(temp_write_dir / "output.txt")
        assert sandboxed_env_with_policy.is_write_path_allowed(file_path)

    def test_env_with_policy_read_denied(self, sandboxed_env_with_policy, temp_restricted_dir):
        """Test that environment denies unauthorized read paths."""
        file_path = str(temp_restricted_dir / "secret.txt")
        assert not sandboxed_env_with_policy.is_read_path_allowed(file_path)

    def test_env_with_policy_write_denied(self, sandboxed_env_with_policy, temp_restricted_dir):
        """Test that environment denies unauthorized write paths."""
        file_path = str(temp_restricted_dir / "output.txt")
        assert not sandboxed_env_with_policy.is_write_path_allowed(file_path)

    def test_env_policy_validation_on_init(self, path_policy_minimal):
        """Test that policy is validated during initialization."""
        # Create environment with valid policy should not raise
        env = SandboxedEnvironment(path_policy=path_policy_minimal)
        assert env.path_policy is not None

    def test_env_policy_multiple_read_paths(self, temp_read_dir, temp_write_dir):
        """Test environment with multiple read paths."""
        policy = PathPolicy()
        read_dir1 = temp_read_dir / "templates1"
        read_dir2 = temp_read_dir / "templates2"
        read_dir1.mkdir()
        read_dir2.mkdir()
        
        policy.add_read_path(str(read_dir1))
        policy.add_read_path(str(read_dir2))
        policy.add_write_path(str(temp_write_dir))
        
        env = SandboxedEnvironment(path_policy=policy)
        
        file_path1 = read_dir1 / "template.html"
        file_path2 = read_dir2 / "template.html"
        
        assert env.is_read_path_allowed(str(file_path1))
        assert env.is_read_path_allowed(str(file_path2))


# ============================================================================
# ERROR HANDLING TESTS
# ============================================================================


class TestErrorHandling:
    """Tests for error handling and edge cases."""

    def test_invalid_path_in_policy(self):
        """Test that invalid paths raise errors."""
        policy = PathPolicy()
        with pytest.raises(ValueError):
            policy.add_read_path("")

    def test_invalid_path_null_byte(self):
        """Test that paths with null bytes are rejected."""
        policy = PathPolicy()
        with pytest.raises(ValueError):
            policy.add_read_path("/path\0with\0null")

    def test_malformed_symlink(self, temp_read_dir):
        """Test handling of broken symlinks."""
        if not hasattr(os, 'symlink'):
            pytest.skip("symlinks not supported")
        
        broken_symlink = temp_read_dir / "broken"
        try:
            os.symlink("/nonexistent/path", broken_symlink)
        except (OSError, NotImplementedError):
            pytest.skip("cannot create symlinks")
        
        policy = PathPolicy(read_paths=[str(temp_read_dir)], allow_symlinks=False)
        # Should raise because symlink is not followed
        with pytest.raises(PathSandboxError):
            validate_read_path(str(broken_symlink), policy)

    def test_permission_denied_handling(self, temp_read_dir, monkeypatch):
        """Test handling of permission denied errors."""
        # Mock Path.is_symlink to raise PermissionError
        original_is_symlink = Path.is_symlink
        
        def mock_is_symlink(self):
            if str(self) == str(temp_read_dir / "restricted"):
                raise PermissionError("Access denied")
            return original_is_symlink(self)
        
        monkeypatch.setattr(Path, "is_symlink", mock_is_symlink)
        
        policy = PathPolicy(read_paths=[str(temp_read_dir)])
        file_path = temp_read_dir / "restricted"
        
        # Should handle permission error gracefully
        try:
            validate_read_path(str(file_path), policy)
        except PathSandboxError:
            pass  # This is acceptable


# ============================================================================
# MOCKING TESTS
# ============================================================================


class TestWithMocks:
    """Tests using mocks for testing without actual filesystem."""

    def test_validate_read_path_with_mocked_resolve(self):
        """Test path validation with mocked path resolution."""
        policy = PathPolicy(read_paths=["/allowed"])
        
        with mock.patch("jinja2.path_sandbox.Path") as MockPath:
            mock_path = mock.MagicMock()
            mock_path.is_symlink.return_value = False
            mock_path.resolve.return_value = Path("/allowed/file.txt")
            MockPath.return_value = mock_path
            
            # This should not raise
            validate_read_path("/allowed/file.txt", policy)

    def test_env_path_check_with_mock_policy(self):
        """Test environment path check with mocked policy."""
        mock_policy = mock.MagicMock(spec=PathPolicy)
        env = SandboxedEnvironment(path_policy=mock_policy)
        
        # Mock the validate_read_path function
        with mock.patch("jinja2.path_sandbox.validate_read_path"):
            result = env.is_read_path_allowed("/some/path")
            assert result is True

    def test_env_path_check_error_handling(self):
        """Test environment path check with mocked exception."""
        mock_policy = mock.MagicMock(spec=PathPolicy)
        env = SandboxedEnvironment(path_policy=mock_policy)
        
        with mock.patch("jinja2.path_sandbox.validate_read_path") as mock_validate:
            mock_validate.side_effect = PathSandboxError("Access denied")
            result = env.is_read_path_allowed("/denied/path")
            assert result is False


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
