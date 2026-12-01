# internal/sandbox provenance

The cgroup / pids / memory / timeout / output-capture guard in this package is
vendored from the upstream ARTEX project (`RuoJi6/ARTEX`, package
`internal/toolguard`), which is licensed **AGPL-3.0**. Files copied verbatim
(only the Go package name was changed `toolguard` -> `sandbox`):

- runner.go, cgroup_linux.go, cgroup_other.go, config.go, capped_buffer.go
- proc_linux.go, proc_unix.go, proc_parse.go, proc_other.go, proc_windows.go, proc_bsd.go

The norma-coupled files from upstream (`bash.go`, `background.go`, which depend
on `github.com/Autumn-27/norma`) were intentionally NOT copied. `exec.go` is
original partex code that provides an ARTEX-CC-native entry point (`RunCommand`,
`ProxyEnv`) over the vendored guard, with no norma dependency. `ProxyEnv` mirrors
upstream `agent.proxyEnv` (also AGPL-3.0).

partex (ARTEX-CC) is itself AGPL-3.0, so this vendoring is license-compatible.
Keep this note when syncing upstream toolguard changes.
