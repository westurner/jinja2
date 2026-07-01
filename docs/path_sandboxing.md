# Path Sandboxing for Jinja2

Path sandboxing is a security layer that restricts which filesystem paths templates can access (read or write). This is essential when rendering untrusted templates.

## Overview

By default, templates have no access to the filesystem. You must explicitly whitelist directories and files for reading or writing.

### Security Model

- **Strict by default**: No paths allowed unless explicitly whitelisted
- **Deny list** for symlinks: By default, symlinks are not followed (preventing escape from allowed directories)
- **Canonical path checking**: Verifies paths resolve within allowed boundaries

## Basic Usage

### Creating a Path Policy

```python
from jinja2.path_sandbox import PathPolicy

# Create an empty policy (no access by default)
policy = PathPolicy()

# Add allowed read paths
policy.add_read_path("/var/templates")
policy.add_read_path("/opt/templates")

# Add allowed write paths
policy.add_write_path("/tmp/output")

# Configure symlink handling
policy.set_allow_symlinks(False)  # Default: block symlinks

# Method chaining is supported
policy = (
    PathPolicy()
    .add_read_path("/var/templates")
    .add_write_path("/tmp/output")
    .set_allow_symlinks(False)
)
```

### Using with SandboxedEnvironment

```python
from jinja2 import SandboxedEnvironment
from jinja2.path_sandbox import PathPolicy

# Create policy
policy = PathPolicy()
policy.add_read_path("/var/templates")
policy.add_write_path("/tmp/output")

# Create environment with policy
env = SandboxedEnvironment(path_policy=policy)

# Check if paths are allowed
if env.is_read_path_allowed("/var/templates/file.html"):
    # Safe to read this path
    pass

if env.is_write_path_allowed("/tmp/output/result.txt"):
    # Safe to write to this path
    pass
```

## Configuration Options

### Multiple Read/Write Paths

```python
policy = PathPolicy()
policy.add_read_path("/app/templates")
policy.add_read_path("/app/includes")
policy.add_read_path("/shared/components")
policy.add_write_path("/tmp/cache")
policy.add_write_path("/app/output")
```

### Symlink Handling

By default, symlinks are blocked to prevent escaping sandboxed directories:

```python
# Block symlinks (default, most secure)
policy = PathPolicy().set_allow_symlinks(False)

# Allow symlinks (less secure, but needed for some setups)
policy = PathPolicy().set_allow_symlinks(True)
```

**Important**: With `allow_symlinks=True`, a symlink can still escape the sandbox if it points outside allowed directories. Symlinks are only allowed if they resolve within allowed paths.

### Constructor Options

```python
policy = PathPolicy(
    read_paths=["/var/templates", "/opt/templates"],
    write_paths=["/tmp/output"],
    allow_symlinks=False,
)
```

## Error Handling

### PathSandboxError

When a template violates path sandboxing rules, a `PathSandboxError` is raised:

```python
from jinja2.path_sandbox import PathSandboxError, validate_read_path

policy = PathPolicy(read_paths=["/allowed"])

try:
    validate_read_path("/etc/passwd", policy)
except PathSandboxError as e:
    print(f"Access denied: {e}")
    # Output: "Access denied: path outside whitelist: /etc/passwd ..."
```

### Checking Path Access

```python
env = SandboxedEnvironment(path_policy=policy)

# Safe check (returns boolean)
if env.is_read_path_allowed(path):
    # Safe to proceed
    pass

# Strict check (raises exception on failure)
try:
    from jinja2.path_sandbox import validate_read_path
    validate_read_path(path, policy)
except PathSandboxError:
    # Handle access denied
    pass
```

## Path Resolution

### How Paths Are Checked

1. **Normalization**: Paths are normalized (`.` and `..` components resolved)
2. **Symlink checking**: If symlinks are disabled, symlinks are detected and blocked
3. **Canonical resolution**: Paths are resolved to their canonical form
4. **Whitelist check**: The canonical path is checked against allowed directories
5. **Subpath validation**: The path must be under an allowed directory, not just prefixed

### Example: Canonical Path Checking

```python
policy = PathPolicy(read_paths=["/var/templates"])

# These are all equivalent and allowed:
validate_read_path("/var/templates/file.html", policy)
validate_read_path("/var/templates/./file.html", policy)
validate_read_path("/var/templates/subdir/../file.html", policy)

# This escapes the sandbox and is blocked:
validate_read_path("/var/templates/../../etc/passwd", policy)
```

## Best Practices

### 1. Use Absolute Paths

```python
# Good: absolute paths
policy.add_read_path("/var/templates")

# Avoid: relative paths (ambiguous)
policy.add_read_path("templates")
```

### 2. Separate Read and Write Directories

```python
# Good: separate directories
policy.add_read_path("/var/templates")  # Read-only templates
policy.add_write_path("/tmp/output")     # Write-only output

# Avoid: allowing both read and write in same directory
```

### 3. Validate Policy at Initialization

```python
policy = PathPolicy()
policy.add_read_path("/var/templates")

try:
    policy.validate()  # Check for consistency
    env = SandboxedEnvironment(path_policy=policy)
except ValueError as e:
    print(f"Invalid policy: {e}")
```

### 4. Disable Symlinks by Default

```python
# Good: secure by default
policy = PathPolicy().set_allow_symlinks(False)

# Only enable if necessary
if needs_symlink_support:
    policy = PathPolicy().set_allow_symlinks(True)
```

### 5. Log Access Attempts

Path sandboxing integrates with Python's `logging` module:

```python
import logging
logging.basicConfig(level=logging.DEBUG)

# Now path checks are logged:
# DEBUG:jinja2.path_sandbox:path allowed: /var/templates/file.html
# DEBUG:jinja2.path_sandbox:path_policy: 1 read paths, 1 write paths, symlinks=False
```

## Examples

### Example 1: Rendering Untrusted Templates

```python
from jinja2 import SandboxedEnvironment, FileSystemLoader
from jinja2.path_sandbox import PathPolicy

# Create policy restricting to a specific directory
policy = PathPolicy()
policy.add_read_path("/app/user_templates")
policy.add_write_path("/tmp/rendered_output")

# Create environment
loader = FileSystemLoader("/app/user_templates")
env = SandboxedEnvironment(
    loader=loader,
    path_policy=policy,
)

# Render template (safe from arbitrary file access)
template = env.get_template("user_template.html")
result = template.render(name="World")
```

### Example 2: Multi-Environment Setup

```python
from jinja2 import SandboxedEnvironment
from jinja2.path_sandbox import PathPolicy

# Define policies for different environments
policies = {
    "development": PathPolicy()
        .add_read_path("/app/dev/templates")
        .add_write_path("/app/dev/output")
        .set_allow_symlinks(True),
    
    "production": PathPolicy()
        .add_read_path("/app/prod/templates")
        .add_write_path("/app/prod/output")
        .set_allow_symlinks(False),
}

# Create environments
envs = {
    name: SandboxedEnvironment(path_policy=policy)
    for name, policy in policies.items()
}
```

### Example 3: Checking Paths Before Access

```python
from jinja2.path_sandbox import PathSandboxError

env = SandboxedEnvironment(path_policy=policy)

paths_to_check = [
    "/var/templates/safe.html",
    "/etc/passwd",
    "/tmp/output.txt",
]

for path in paths_to_check:
    if path.endswith(".html"):
        allowed = env.is_read_path_allowed(path)
    else:
        allowed = env.is_write_path_allowed(path)
    
    print(f"{path}: {'allowed' if allowed else 'denied'}")
```

## Integration with Loaders

Path sandboxing works with Jinja2's loaders:

```python
from jinja2 import SandboxedEnvironment, FileSystemLoader
from jinja2.path_sandbox import PathPolicy

# Create policy for loader
policy = PathPolicy(read_paths=["/app/templates"])

# Use with FileSystemLoader
loader = FileSystemLoader("/app/templates")
env = SandboxedEnvironment(
    loader=loader,
    path_policy=policy,
)

# The loader still accesses files; path_policy restricts
# what templates can access if they attempt file I/O
```

## Limitations and Considerations

### Symlink Behavior

- **Symlinks disabled** (default): Symlinks are detected and blocked
- **Symlinks enabled**: Symlinks are followed but must resolve within allowed directories

### Performance

- Path checking has minimal overhead (path normalization + whitelist check)
- Logging is optional and can be disabled for production

### Not a Guarantee

Path sandboxing is one layer of defense. For maximum security:

1. Use with `SandboxedEnvironment` (not regular `Environment`)
2. Restrict other template features (e.g., disabled dangerous filters)
3. Run templates in isolated processes
4. Limit template capabilities with `getattr` and `getitem` restrictions

### External File Access

Path sandboxing only affects direct filesystem operations. If templates call Python functions that access files, those functions must independently validate paths.

## API Reference

### PathPolicy

```python
class PathPolicy:
    def __init__(
        self,
        read_paths: Optional[List[str]] = None,
        write_paths: Optional[List[str]] = None,
        allow_symlinks: bool = False,
    ) -> None:
        """Initialize a path policy."""
    
    def add_read_path(self, path: str) -> "PathPolicy":
        """Add an allowed read path. Returns self for chaining."""
    
    def add_write_path(self, path: str) -> "PathPolicy":
        """Add an allowed write path. Returns self for chaining."""
    
    def set_allow_symlinks(self, allow: bool = True) -> "PathPolicy":
        """Configure symlink following. Returns self for chaining."""
    
    def validate(self) -> None:
        """Validate the policy for consistency. Raises ValueError if invalid."""
```

### Validation Functions

```python
def validate_read_path(
    file_path: str,
    policy: Optional[PathPolicy],
) -> None:
    """Check if a path is allowed for reading. Raises PathSandboxError if denied."""

def validate_write_path(
    file_path: str,
    policy: Optional[PathPolicy],
) -> None:
    """Check if a path is allowed for writing. Raises PathSandboxError if denied."""
```

### SandboxedEnvironment Extensions

```python
class SandboxedEnvironment(Environment):
    def __init__(
        self,
        *args: Any,
        path_policy: Optional[PathPolicy] = None,
        **kwargs: Any,
    ) -> None:
        """Initialize with optional path_policy."""
    
    def is_read_path_allowed(self, path: str) -> bool:
        """Check if a path is allowed for reading. Returns bool."""
    
    def is_write_path_allowed(self, path: str) -> bool:
        """Check if a path is allowed for writing. Returns bool."""
```

## Changelog

- **v1.0**: Initial path sandboxing support
  - `PathPolicy` class for configuration
  - Read/write path validation
  - Symlink control
  - Integration with `SandboxedEnvironment`
