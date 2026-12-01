# Maintaining partex against upstream

partex is a fork with two upstreams:

- **upstream** = `SREsAreHumanToo/ARTEX-CC` (the base / tool surface)
- **donor** = `RuoJi6/ARTEX` (the hardened executor; `internal/sandbox` is vendored
  from its `internal/toolguard`)

Remotes on the fork: `origin` (this repo), `upstream`, `donor`.

## Why merges stay cheap

Almost all partex code lives in NEW paths upstream never touches, so they never
conflict on a merge:

- `gateway/` — the Prajvis gateway + provisioner
- `charts/` — the Helm chart
- `plugins/` — the operator plugin/skill
- `internal/sandbox/` — the vendored donor executor (self-contained)
- `.gitlab-ci.yml`, `MAINTAINING.md`

The only in-place edits to upstream ARTEX-CC files are small and surgical — this is
the entire realistic conflict surface:

- `tools/evidence_tools.go` — hardened `run_command` + proxy-routed `capture_command_output`
- `cmd/artex-cc/main.go`, `mcpserver/switch.go`, `mcpserver/catalog.go` — one-line
  changes to pass the traffic proxy into tool registration
- `docker-entrypoint.sh` — gate `--web` behind `ARTEX_WEB` (MCP-only by default)

Keep it this way: prefer adding to the Prajvis-owned paths over editing upstream files.

## Weekly automated sync

A scheduled agent task runs every Monday:

1. `git fetch upstream && git fetch donor --tags`
2. `git merge upstream/main` onto a `sync/<date>` branch
3. build + test (same commands as CI)
4. push the branch — GitLab CI runs on it
5. log the result into the dev-tracker project `artex-hardened-fork`
6. **only pings a human on conflicts or test/CI failures**

Nothing auto-merges to `main` and nothing auto-deploys. A human reviews the green
`sync/<date>` branch (and the CI run) and merges it.

## Refreshing the vendored executor

`internal/sandbox/` is the stdlib-only subset of the donor’s `internal/toolguard`
(see `internal/sandbox/PROVENANCE.md`). When the donor ships security fixes to
toolguard, the weekly sync flags it; re-vendor the stdlib files (package rename only)
and keep `internal/sandbox/exec.go` (the ARTEX-CC-native entrypoint). No norma
dependency enters the fork.

## Releasing

CI builds the images on the default branch and on tags. Cut a tag to publish an
immutable image set; deploy with the Helm chart.
