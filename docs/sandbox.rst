Sandbox
=======

The Jinja sandbox can be used to render untrusted templates. Access to
attributes, method calls, operators, mutating data structures, and
string formatting can be intercepted and prohibited. Additionally, file
system access can be restricted to specific paths.

.. code-block:: pycon

    >>> from jinja2.sandbox import SandboxedEnvironment
    >>> env = SandboxedEnvironment()
    >>> func = lambda: "Hello, Sandbox!"
    >>> env.from_string("{{ func() }}").render(func=func)
    'Hello, Sandbox!'
    >>> env.from_string("{{ func.__code__.co_code }}").render(func=func)
    Traceback (most recent call last):
      ...
    SecurityError: access to attribute '__code__' of 'function' object is unsafe.

A sandboxed environment can be useful, for example, to allow users of an
internal reporting system to create custom emails. You would document
what data is available in the templates, then the user would write a
template using that information. Your code would generate the report
data and pass it to the user's sandboxed template to render.

Path Sandboxing
~~~~~~~~~~~~~~~~

For additional security, you can restrict file system access using path
sandboxing. This prevents templates from reading or writing arbitrary files:

.. code-block:: python

    from jinja2.sandbox import SandboxedEnvironment
    from jinja2.path_sandbox import PathPolicy

    # Create a policy restricting file access
    policy = PathPolicy()
    policy.add_read_path("/var/templates")
    policy.add_write_path("/tmp/output")

    # Create environment with the policy
    env = SandboxedEnvironment(path_policy=policy)

    # These paths are allowed
    if env.is_read_path_allowed("/var/templates/user_template.html"):
        with open("/var/templates/user_template.html") as f:
            template = env.from_string(f.read())

    # This would be denied
    if env.is_read_path_allowed("/etc/passwd"):
        # This check returns False, preventing unauthorized access
        pass


Security Considerations
-----------------------

The sandbox alone is not a solution for perfect security. It should be
used as part of a **defense-in-depth** strategy. Keep these things in
mind when using the sandbox.

Templates can still raise errors when compiled or rendered. Your code
should attempt to catch errors instead of crashing.

It is possible to construct a relatively small template that renders to
a very large amount of output, which could correspond to a high use of
CPU or memory. You should run your application with limits on resources
such as CPU and memory to mitigate this.

Jinja only renders text, it does not understand, for example, JavaScript
code. Depending on how the rendered template will be used, you may need
to do other postprocessing to restrict the output.

Pass only the data that is relevant to the template. Avoid passing
global data, or objects with methods that have side effects. By default
the sandbox prevents private and internal attribute access. You can
override :meth:`~SandboxedEnvironment.is_safe_attribute` to further
restrict attributes access. Decorate methods with :func:`unsafe` to
prevent calling them from templates when passing objects as data. Use
:class:`ImmutableSandboxedEnvironment` to prevent modifying lists and
dictionaries.

Defense-in-Depth Strategy
~~~~~~~~~~~~~~~~~~~~~~~~~~

When rendering untrusted templates, use multiple layers of security:

1. **Sandbox the environment** — Use :class:`SandboxedEnvironment` to
   intercept unsafe operations (attributes, methods, operators)

2. **Restrict file system access** — Use :class:`~jinja2.path_sandbox.PathPolicy`
   to limit which directories templates can read from or write to

3. **Limit system calls** — On Linux, use seccomp profiles or run templates
   in isolated processes with restricted syscall capabilities

4. **Enforce resource limits** — Set memory and CPU limits using ``setrlimit()``
   or run templates in separate processes with resource constraints

5. **Isolate execution** — Run templates in separate processes or containers
   with restricted capabilities and privileges

6. **Validate output** — Even with sandboxing, validate and sanitize template
   output before using it (e.g., HTML escaping, script tag filtering)

File System Access
~~~~~~~~~~~~~~~~~~~

If your templates or template data contains code that accesses the file
system, use path sandboxing to restrict which directories can be read
from or written to. By default, no paths are allowed. You must
explicitly whitelist directories:

.. code-block:: python

    from jinja2.path_sandbox import PathPolicy
    from jinja2.sandbox import SandboxedEnvironment

    policy = PathPolicy()
    policy.add_read_path("/app/templates")
    policy.add_write_path("/tmp/output")

    env = SandboxedEnvironment(path_policy=policy)

**Symlink Handling**

By default, symlinks are blocked to prevent escape attacks. To allow symlinks
globally, use the ``set_allow_symlinks()`` method:

.. code-block:: python

    from jinja2.path_sandbox import PathPolicy

    policy = PathPolicy()
    policy.add_read_path("/app/templates")
    
    # Allow symlinks in the policy (default is blocked)
    policy.set_allow_symlinks(allow=True)
    
    # Or explicitly disable symlinks (default behavior)
    policy.set_allow_symlinks(allow=False)

To check if a path is a symlink before rendering:

.. code-block:: python

    import os
    from jinja2.sandbox import SandboxedEnvironment

    template_path = "/app/templates/user_template.html"
    
    # Check if path is a symlink
    if os.path.islink(template_path):
        print("This is a symlink")
        # If symlinks are disabled in the policy, this will be rejected
    
    # Always check access before opening
    if env.is_read_path_allowed(template_path):
        with open(template_path) as f:
            template = env.from_string(f.read())
            result = template.render()
    else:
        print("Access denied by path sandbox policy")

Path sandboxing provides defense-in-depth by:

- Restricting file system operations to whitelisted directories
- Preventing directory traversal attacks using ``..`` paths
- Blocking symlink escapes by default (configurable per path)
- Validating canonical paths to ensure containment

For details, see the :doc:`path_sandboxing` documentation.

Syscall Filtering (Linux)
~~~~~~~~~~~~~~~~~~~~~~~~~

On Linux systems, you can use seccomp (secure computing mode) to restrict
which system calls templates can invoke. This is particularly useful when
running untrusted code in isolated environments.

Jinja2 provides built-in seccomp support through the
:class:`~jinja2.sandbox.SandboxedEnvironment` class. Two filtering modes
are available:

- **MINIMAL** (mode=1): Allows only 9 essential syscalls for template rendering
- **BROAD** (mode=2): Allows ~20 syscalls for better compatibility

To apply seccomp filtering:

.. code-block:: python

    from jinja2.sandbox import SandboxedEnvironment

    # Apply seccomp filter before creating environment
    SandboxedEnvironment.apply_seccomp_filter(mode=1)  # MINIMAL

    # Now create and use the environment
    env = SandboxedEnvironment()
    template = env.from_string("Hello {{ name }}!")
    print(template.render(name="World"))

    # Get list of allowed syscalls
    allowed = SandboxedEnvironment.get_allowed_syscalls(mode=1)
    print(f"Allowed syscalls: {allowed}")

**Note**: Seccomp filtering requires:

- Linux system with seccomp support in the kernel
- libseccomp development headers installed (``apt install libseccomp2 libseccomp-dev``)
- Process will be terminated on denied syscall (cannot be caught)
- Applies to entire process and all threads

Resource Limits
~~~~~~~~~~~~~~~

To prevent templates from consuming excessive system resources, you can
enforce memory and CPU time limits using :class:`~jinja2.resource_limits.ResourceLimits`.

The ``ResourceLimits`` class provides a context manager interface for
safely applying and restoring limits:

.. code-block:: python

    from jinja2.sandbox import SandboxedEnvironment
    from jinja2.resource_limits import ResourceLimits

    def render_untrusted_template(template_str, context):
        # Create limits: 512 MB memory, 10 second CPU time
        limits = ResourceLimits(memory_limit_mb=512, cpu_time_seconds=10)

        with limits:
            env = SandboxedEnvironment()
            template = env.from_string(template_str)
            return template.render(context)

Alternatively, use the functional interface:

.. code-block:: python

    from jinja2.sandbox import SandboxedEnvironment
    from jinja2.resource_limits import apply_resource_limits

    with apply_resource_limits(memory_limit_mb=512, cpu_time_seconds=10):
        env = SandboxedEnvironment()
        template = env.from_string("{{ items | list }}")
        print(template.render(items=range(1000)))

**Note**: Resource limits:

- Work on Unix-like systems (Linux, macOS, BSD)
- Not available on Windows
- Memory limit uses ``RLIMIT_AS`` (virtual memory)
- CPU limit uses ``RLIMIT_CPU`` (wall-clock time)
- Limits are restored automatically when exiting context
- Apply to the current process only


API
---

.. module:: jinja2.sandbox

.. autoclass:: SandboxedEnvironment([options])
    :members: is_safe_attribute, is_safe_callable, is_read_path_allowed,
              is_write_path_allowed, apply_seccomp_filter, get_allowed_syscalls,
              default_binop_table, default_unop_table, intercepted_binops,
              intercepted_unops, call_binop, call_unop

.. autoclass:: ImmutableSandboxedEnvironment([options])

.. autoexception:: SecurityError

.. autofunction:: unsafe

.. autofunction:: is_internal_attribute

.. autofunction:: modifies_known_mutable


Seccomp Filtering API
~~~~~~~~~~~~~~~~~~~~~

.. module:: jinja2.seccomp

.. autoclass:: SeccompMode
    :members:

.. autofunction:: apply_seccomp_filter

.. autofunction:: is_seccomp_available

.. autofunction:: get_allowed_syscalls

.. autoexception:: SeccompError


Resource Limits API
~~~~~~~~~~~~~~~~~~~

.. module:: jinja2.resource_limits

.. autoclass:: ResourceLimits
    :members: apply, restore

.. autofunction:: apply_resource_limits

.. autofunction:: get_current_limits

.. autoexception:: ResourceLimitError


Path Sandboxing API
~~~~~~~~~~~~~~~~~~~

.. module:: jinja2.path_sandbox

.. autoclass:: PathPolicy
    :members: add_read_path, add_write_path, set_allow_symlinks, validate

.. autofunction:: validate_read_path

.. autofunction:: validate_write_path

.. autoexception:: PathSandboxError

For complete documentation on path sandboxing, see :doc:`path_sandboxing`.


Operator Intercepting
---------------------

For performance, Jinja outputs operators directly when compiling. This
means it's not possible to intercept operator behavior by overriding
:meth:`SandboxEnvironment.call <Environment.call>` by default, because
operator special methods are handled by the Python interpreter, and
might not correspond with exactly one method depending on the operator's
use.

The sandbox can instruct the compiler to output a function to intercept
certain operators instead. Override
:attr:`SandboxedEnvironment.intercepted_binops` and
:attr:`SandboxedEnvironment.intercepted_unops` with the operator symbols
you want to intercept. The compiler will replace the symbols with calls
to :meth:`SandboxedEnvironment.call_binop` and
:meth:`SandboxedEnvironment.call_unop` instead. The default
implementation of those methods will use
:attr:`SandboxedEnvironment.binop_table` and
:attr:`SandboxedEnvironment.unop_table` to translate operator symbols
into :mod:`operator` functions.

For example, the power (``**``) operator can be disabled:

.. code-block:: python

    from jinja2.sandbox import SandboxedEnvironment

    class MyEnvironment(SandboxedEnvironment):
        intercepted_binops = frozenset(["**"])

        def call_binop(self, context, operator, left, right):
            if operator == "**":
                return self.undefined("The power (**) operator is unavailable.")

            return super().call_binop(self, context, operator, left, right)


Security Features Summary
-------------------------

Jinja2's sandbox provides comprehensive security through multiple layers:

**Sandbox Environment** (:class:`SandboxedEnvironment`)
    - Restricts access to object attributes (private/internal)
    - Prevents unsafe method calls
    - Intercepts binary and unary operators
    - Prevents mutation of built-in types
    - Prevents format string attacks

**Path Sandboxing** (:class:`~jinja2.path_sandbox.PathPolicy`)
    - Whitelist-based file system access control
    - Prevents directory traversal attacks
    - Blocks symlink escapes by default
    - Separate read/write path lists
    - Canonical path validation

**Seccomp Filtering** (:class:`~jinja2.seccomp.SeccompMode`)
    - Linux kernel-level syscall restriction
    - MINIMAL mode: 9 essential syscalls
    - BROAD mode: ~20 syscalls for compatibility
    - Process termination on denied syscall (cannot be caught)

**Resource Limits** (:class:`~jinja2.resource_limits.ResourceLimits`)
    - Virtual memory limits (RLIMIT_AS)
    - CPU time limits (RLIMIT_CPU)
    - Context manager interface for safe application/restoration
    - Unix-like systems (Linux, macOS, BSD)

**Complete Example: Multi-Layer Security**

.. code-block:: python

    from jinja2.sandbox import SandboxedEnvironment
    from jinja2.path_sandbox import PathPolicy
    from jinja2.resource_limits import ResourceLimits

    # 1. Create path policy (file system access)
    policy = PathPolicy()
    policy.add_read_path("/var/templates")
    policy.add_write_path("/tmp/output")
    
    # Symlinks are blocked by default. To allow them:
    # policy.set_allow_symlinks(allow=True)

    # 2. Apply seccomp filtering (syscall restriction - Linux only)
    try:
        SandboxedEnvironment.apply_seccomp_filter(mode=1)  # MINIMAL
    except Exception as e:
        print(f"Seccomp not available: {e}")

    # 3. Create environment with path policy
    env = SandboxedEnvironment(path_policy=policy)

    # 4. Apply resource limits (memory/CPU)
    limits = ResourceLimits(memory_limit_mb=256, cpu_time_seconds=5)

    with limits:
        template = env.from_string("{{ expensive_operation() }}")
        result = template.render(expensive_operation=lambda: range(1000))
        print(result)
