# Delegation Overview

Skill scope: routing parallelizable work across background/foreground agents, built-in types, custom agents, agent teams/swarms.

## Two Delegation Systems

| System | Tool | Use Case |
|---|---|---|
| Custom agents (one-shot) | `Task(subagent_type="general-purpose", prompt=<ComposeAgent output>)` | Parallel workers with unique identity (trait composition). No shared state. |
| Claude Code Teams (persistent) | `TeamCreate` → `TaskCreate` → `SendMessage` | Coordinated team with shared task list, message passing, multi-turn collaboration. |

## When to Delegate

- 3+ independent workstreams at Extended+ effort
- Multiple identical non-serial tasks
- Specialized expertise (architecture / implementation / ISC)
- Large codebase changes spanning 5+ files
- Research + execution concurrently

## Pattern Catalog

1. **Built-in agents** — `Task(subagent_type="Engineer|Architect|Algorithm|Explore|Plan")`
2. **Worktree isolation** — `isolation: "worktree"` for file-safe parallelism
3. **Background agents** — `run_in_background: true`
4. **Agent teams** — `TeamCreate` for persistent coordination

See SKILL.md for full routing matrix + pattern bodies.
