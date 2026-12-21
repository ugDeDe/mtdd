# Reactor backend

Set `reactor_backend` at the top level of the JSON configuration. Omitting
the key is equivalent to `"reactor_backend": "epoll"`.

| Value | Startup behavior |
| --- | --- |
| `"epoll"` | Use epoll without attempting io_uring setup. |
| `"io_uring"` | Require io_uring. If setup fails, mtdd fails to start. |
| `"auto"` | Try io_uring and fall back to epoll if setup fails. |

The strings are case-sensitive. There is no environment variable override.
Restart mtdd to switch modes. SIGHUP validates the file but keeps the startup
mode. `GET /v1/config` reports that configured mode, so `"auto"` alone does
not tell you which backend is running.

`--check-config` validates the setting without testing io_uring availability.
Kernel support, container seccomp rules, and service resource limits can all
affect setup. Test startup under the same restrictions as the deployed service.
Use `"io_uring"` when a fallback would invalidate a test, or set `"epoll"`
and restart to return to the default. Automatic fallback applies only during
setup; it does not switch backends after a runtime error.
