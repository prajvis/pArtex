# Maintaining partex against upstream

partex is a fork with two upstreams:

- upstream = SREsAreHumanToo/ARTEX-CC (the base / tool surface)
- donor = RuoJi6/ARTEX (the hardened executor; internal/sandbox is vendored from its internal/toolguard)

## Why merges stay cheap

Almost all partex code lives in NEW paths upstream never touches, so they never conflict on a merge:

- gateway/ - the Prajvis gateway + provisioner
- charts/ - the Helm chart
- partex-plugin/ - the installable operator plugin (skills; self-hosted MCP, not bundled)
- sandbox/skills/ - the recon scripts baked into the image
- internal/sandbox/ - the vendored donor executor (self-contained)
- docs/partex/, MAINTAINING.md, .github/

The in-place edits to upstream ARTEX-CC files are the entire realistic conflict surface:

- tools/evidence_tools.go - hardened run_command + proxy-routed capture_command_output, and the egress scope check
- cmd/artex-cc/main.go, mcpserver/switch.go, mcpserver/catalog.go - pass the traffic proxy into tool registration
- docker-entrypoint.sh - gate --web behind ARTEX_WEB (MCP-only by default)
- Dockerfile - the skill-runtime layer (chromium, node deps, python deps, baked scripts)

Keep it this way: prefer adding to the Prajvis-owned paths over editing upstream files.

## Adding or removing a tool

The tool catalog has a fixed expected count. When you add or remove a tool, update:

- the count in mcpserver/catalog_test.go
- the ~N tools figure in README.md and in docs/architecture-*.svg
- the demo fixture: go test ./api -run TestDemoToolsFixture -update-demo-fixture

## Refreshing the vendored executor

internal/sandbox/ is the stdlib-only subset of the donor internal/toolguard (see internal/sandbox/PROVENANCE.md). When the donor ships toolguard security fixes, re-vendor the stdlib files (package rename only) and keep internal/sandbox/exec.go (the ARTEX-CC-native entrypoint). No new module dependency enters the fork.

## Releasing

CI runs on pull requests and on pushes to main. Every push to main builds and publishes the images and the Helm chart to GHCR; chart version 0.1.<build> pins the images from that commit. There is no separate tag step. See docs/partex/OPERATIONS.md for install and upgrade.
