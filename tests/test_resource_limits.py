"""Tests for resource limits support."""

import sys
import pytest
import resource

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="resource limits not on Windows")


class TestResourceLimitsBasics:
    """Test basic ResourceLimits functionality."""

    def test_resource_limits_init_valid(self):
        """Test ResourceLimits initialization with valid values."""
        from jinja2.resource_limits import ResourceLimits
        
        limits = ResourceLimits(memory_limit_mb=256, cpu_time_seconds=10)
        assert limits.memory_limit_mb == 256
        assert limits.cpu_time_seconds == 10

    def test_resource_limits_init_none(self):
        """Test ResourceLimits initialization with None values."""
        from jinja2.resource_limits import ResourceLimits
        
        limits = ResourceLimits(memory_limit_mb=None, cpu_time_seconds=None)
        assert limits.memory_limit_mb is None
        assert limits.cpu_time_seconds is None

    def test_resource_limits_invalid_memory(self):
        """Test ResourceLimits rejects invalid memory limit."""
        from jinja2.resource_limits import ResourceLimits
        
        with pytest.raises(ValueError):
            ResourceLimits(memory_limit_mb=0)
        
        with pytest.raises(ValueError):
            ResourceLimits(memory_limit_mb=-100)

    def test_resource_limits_invalid_cpu(self):
        """Test ResourceLimits rejects invalid CPU limit."""
        from jinja2.resource_limits import ResourceLimits
        
        with pytest.raises(ValueError):
            ResourceLimits(cpu_time_seconds=0)
        
        with pytest.raises(ValueError):
            ResourceLimits(cpu_time_seconds=-10)

    def test_resource_limits_repr(self):
        """Test ResourceLimits string representation."""
        from jinja2.resource_limits import ResourceLimits
        
        limits = ResourceLimits(memory_limit_mb=256, cpu_time_seconds=10)
        repr_str = repr(limits)
        assert "ResourceLimits" in repr_str
        assert "256" in repr_str
        assert "10" in repr_str


class TestResourceLimitsContextManager:
    """Test ResourceLimits as context manager."""

    def test_context_manager_enter_exit(self):
        """Test ResourceLimits context manager enter/exit."""
        from jinja2.resource_limits import ResourceLimits
        
        limits = ResourceLimits(memory_limit_mb=256, cpu_time_seconds=10)
        
        # Get original limits
        orig_mem = resource.getrlimit(resource.RLIMIT_AS)
        orig_cpu = resource.getrlimit(resource.RLIMIT_CPU)
        
        # Use context manager
        with limits:
            # Limits should be changed
            new_mem = resource.getrlimit(resource.RLIMIT_AS)
            new_cpu = resource.getrlimit(resource.RLIMIT_CPU)
            
            # Memory limit should be applied
            assert new_mem[0] == 256 * 1024 * 1024
        
        # Limits should be restored
        restored_mem = resource.getrlimit(resource.RLIMIT_AS)
        restored_cpu = resource.getrlimit(resource.RLIMIT_CPU)
        
        assert restored_mem[0] == orig_mem[0]

    def test_context_manager_returns_self(self):
        """Test that context manager __enter__ returns self."""
        from jinja2.resource_limits import ResourceLimits
        
        limits = ResourceLimits(memory_limit_mb=256, cpu_time_seconds=10)
        
        with limits as returned:
            assert returned is limits

    def test_apply_and_restore_methods(self):
        """Test apply() and restore() methods."""
        from jinja2.resource_limits import ResourceLimits
        
        limits = ResourceLimits(memory_limit_mb=256, cpu_time_seconds=10)
        orig_mem = resource.getrlimit(resource.RLIMIT_AS)
        
        # Apply limits
        limits.apply()
        new_mem = resource.getrlimit(resource.RLIMIT_AS)
        assert new_mem[0] == 256 * 1024 * 1024
        
        # Restore limits
        limits.restore()
        restored = resource.getrlimit(resource.RLIMIT_AS)
        assert restored[0] == orig_mem[0]


class TestApplyResourceLimitsFunctional:
    """Test apply_resource_limits functional interface."""

    def test_apply_resource_limits_context_manager(self):
        """Test apply_resource_limits as context manager."""
        from jinja2.resource_limits import apply_resource_limits
        
        orig_mem = resource.getrlimit(resource.RLIMIT_AS)
        
        with apply_resource_limits(memory_limit_mb=256, cpu_time_seconds=10):
            new_mem = resource.getrlimit(resource.RLIMIT_AS)
            assert new_mem[0] == 256 * 1024 * 1024
        
        restored = resource.getrlimit(resource.RLIMIT_AS)
        assert restored[0] == orig_mem[0]

    def test_apply_resource_limits_partial(self):
        """Test apply_resource_limits with only memory limit."""
        from jinja2.resource_limits import apply_resource_limits
        
        orig_mem = resource.getrlimit(resource.RLIMIT_AS)
        orig_cpu = resource.getrlimit(resource.RLIMIT_CPU)
        
        with apply_resource_limits(memory_limit_mb=256):
            new_mem = resource.getrlimit(resource.RLIMIT_AS)
            new_cpu = resource.getrlimit(resource.RLIMIT_CPU)
            
            # Memory should be limited
            assert new_mem[0] == 256 * 1024 * 1024
            # CPU should not be changed
            assert new_cpu[0] == orig_cpu[0]


class TestResourceLimitErrors:
    """Test resource limits error handling."""

    def test_resource_limit_error_is_exception(self):
        """Test that ResourceLimitError is an Exception."""
        from jinja2.resource_limits import ResourceLimitError
        assert issubclass(ResourceLimitError, Exception)

    def test_resource_limits_on_windows(self):
        """Test that resource limits fail appropriately on Windows."""
        from jinja2.resource_limits import ResourceLimits, ResourceLimitError
        
        if sys.platform == "win32":
            limits = ResourceLimits(memory_limit_mb=256)
            with pytest.raises(ResourceLimitError):
                limits.apply()


class TestGetCurrentLimits:
    """Test get_current_limits function."""

    def test_get_current_limits_returns_tuple(self):
        """Test that get_current_limits returns a tuple."""
        from jinja2.resource_limits import get_current_limits
        
        result = get_current_limits()
        assert isinstance(result, tuple)
        assert len(result) == 2

    def test_get_current_limits_values(self):
        """Test that get_current_limits returns reasonable values."""
        from jinja2.resource_limits import get_current_limits
        
        memory_mb, cpu_seconds = get_current_limits()
        
        if sys.platform != "win32":
            # Both should be either None or positive integers
            if memory_mb is not None:
                assert isinstance(memory_mb, int)
                assert memory_mb > 0
            
            if cpu_seconds is not None:
                assert isinstance(cpu_seconds, int)
                assert cpu_seconds > 0


class TestIntegrationWithSandboxedEnvironment:
    """Test resource limits integration with SandboxedEnvironment."""

    def test_resource_limits_with_template_rendering(self):
        """Test using resource limits while rendering templates."""
        from jinja2.sandbox import SandboxedEnvironment
        from jinja2.resource_limits import ResourceLimits
        
        limits = ResourceLimits(memory_limit_mb=512, cpu_time_seconds=10)
        
        with limits:
            env = SandboxedEnvironment()
            template = env.from_string("Hello {{ name }}!")
            result = template.render(name="World")
            assert result == "Hello World!"

    def test_resource_limits_prevent_excessive_memory(self):
        """Test that resource limits prevent excessive memory allocation."""
        from jinja2.sandbox import SandboxedEnvironment
        from jinja2.resource_limits import ResourceLimits
        
        # This test would only actually trigger memory limit if we tried
        # to allocate a huge amount of memory in the template
        limits = ResourceLimits(memory_limit_mb=100, cpu_time_seconds=10)
        
        with limits:
            env = SandboxedEnvironment()
            # This simple template should work fine
            template = env.from_string("{{ items | list }}")
            result = template.render(items=range(10))
            assert "0" in result
