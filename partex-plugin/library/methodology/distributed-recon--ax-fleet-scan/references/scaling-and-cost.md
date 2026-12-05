# Horizontal vs Vertical Scaling — and the Cost Model

Sources:
- https://ax.attacksurge.com/fundamentals/scans/horizontal-vs-vertical-scaling
- https://ax.attacksurge.com/overview/quickstart-guide-1/list-instances

## The two scaling axes

| Axis | What it changes | How to set | Cost effect |
|------|-----------------|-----------|-------------|
| **Horizontal** (fleet size) | number of instances | `ax fleet -i <n>` or `ax scan ... --spinup <n>` | **linear** — `n×` the hourly burn |
| **Vertical** (instance size) | CPU/RAM per instance | `ax sizes select <size>` or `ax init --size <size>` | per-instance `$/M` rises with size |

### Horizontal = "One-to-Many" — split the *target list*

Take a target list (e.g. `myrootdomains.txt`), split it across instances, and run the
*whole* tool/wordlist against each shard. Scans many hosts fast.

```bash
ax scan myrootdomains.txt -m puredns-bruteforce -o myresults
ax scan myrootdomains.txt -m puredns-bruteforce \
  -w /home/op/lists/seclists/Discovery/DNS/bitquark-subdomains-top100000.txt -o myresults
```

### Vertical (per scan) = "Many-to-One" — split the *wordlist*

Take a wordlist (e.g. `bitquark-subdomains-top100000.txt`), split it across instances,
and point the whole fleet at ONE target. Concentrates the fleet on a single host.

```bash
ax scan bitquark-subdomains-top100000.txt -m puredns-single -o myresults
axiom-scan bitquark-subdomains-top100000.txt -m puredns-single tesla.com -o myresults
```

> Note: "vertical" in this doc's One-to-Many / Many-to-One framing is about *what gets
> split*. Separately, `ax sizes` changes the *machine size* — also a cost lever. Both
> raise spend; size raises per-instance `$/M`, count raises the multiplier.

## Cost model

```
projected_cost_usd = instances × hourly_rate_per_instance × runtime_hours
```

- **`ax ls` shows `$/M` = price per MONTH per instance** (and a fleet total). Convert to
  the hourly rate the guard wants:  `hourly = $/M ÷ 730`.
- Ephemeral instances bill **while running**. Powering off may still incur disk cost —
  the only reliable way to stop the meter is `ax rm`.
- Faster ≠ cheaper-per-host. Doubling the fleet ~halves wall-clock but keeps total
  compute-hours roughly constant — until idle/teardown overhead. So scale out for
  *speed*, not to save money, and always tear down promptly.

### Rough per-instance rates (sanity reference — verify with `ax ls`)

Smallest tiers, approximate, USD:

| Provider | Small size | ~$/hr | ~$/M (`$/M` in `ax ls`) |
|----------|-----------|-------|--------------------------|
| DigitalOcean | s-1vcpu-1gb | 0.009 | ~6 |
| DigitalOcean | s-1vcpu-2gb | 0.018 | ~13 |
| Linode | g6-nanode-1 | 0.0075 | ~5 |
| Hetzner | cx22 | ~0.007 | ~5 |
| AWS | t3.medium | ~0.0416 | ~30 |

Always trust the live `$/M` from `ax ls` over this table.

## Staying under $50 per scan

The binding constraint is the cost formula, not the instance count — a 20-box fleet of
small droplets for 6h is only ~$2. Examples (all well under $50):

| Instances | $/hr each | Hours | Projected |
|-----------|-----------|-------|-----------|
| 10 | 0.018 | 6 | $1.08 |
| 20 | 0.018 | 8 | $2.88 |
| 25 | 0.06 | 6 | $9.00 |
| 10 | 0.0416 | 12 | $4.99 |

What actually blows a budget: a fat-fingered `-i 500`, an expensive `--size`, or a
fleet left running for days. The guard (`scripts/ax-budget-guard.sh`) and a disciplined
teardown stop all three.

## Fleet size vs scope — the ratio that matters

`ax scan` splits the **input file** across the fleet, so useful shards =
`min(instances, line_count)`. **Instances beyond the target count sit idle** burning the
provider's per-hour minimum. There is **no single fleet:scope ratio** — it is tool-class
dependent, gated by per-host runtime against the fixed spin-up cost.

| Tool class | Per-host cost | Recommended instances |
|------------|---------------|-----------------------|
| Passive / fast — subfinder, dnsx, httpx | sub-minute | **1 box / 50–100 hosts** (rarely >3) |
| Medium — nuclei (tuned), gowitness | 1–5 min | **1 box / 10–20 hosts** |
| Heavy — ffuf (big wordlist), nuclei (full), `nmap -p-` | 5–30 min | **1 box / 2–5 hosts**, up to 1:1; or go **vertical** (split the wordlist) for one hot host |
| Hard caps | — | `min(target_count, 25)` — never exceed target count |

### Spin-up amortization rule

Spinning up a fleet has a **fixed ~5–6 min provisioning floor** (boot + tool init),
independent of scan size. **Do not deploy a fleet whose _serialized_ scan time is below
~2× spin-up (~12 min)** — under that, a single `ax init` box is cheaper and simpler than a
fleet. Fan out only to beat the clock on genuinely long jobs.

> **Measured (2-host httpx+ffuf, 2× `s-1vcpu-1gb`, syd1):** 495 s total = **343 s spin-up
> (69%)** + 105 s scanning (21%) + 47 s teardown. Spin-up dominated. Lesson: for small
> scope, **deploy once and run every module on the same fleet** (httpx → ffuf → nuclei →
> teardown), never a fresh per-job fleet — that pays the ~6 min tax once instead of per tool.
