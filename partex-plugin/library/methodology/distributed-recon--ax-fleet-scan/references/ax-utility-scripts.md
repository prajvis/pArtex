# Ax Utility Scripts — Full Reference

Source: https://ax.attacksurge.com/fundamentals/ax-utility-scripts

Both command forms coexist and map 1:1. `ax <subcommand>` is the modern wrapper;
the underlying scripts use the legacy `axiom-` prefix. Use whichever is installed —
`ax fleet` == `axiom-fleet`, `ax ls` == `axiom-ls`, etc.

> Always confirm flags on your build with `ax <subcommand> --help` before scripting
> them. The table below is the documented surface, not a guarantee for every fork.

| Script | Purpose | Example | Key flags / subcommands |
|--------|---------|---------|-------------------------|
| `ax` | Wrapper for scripts in `~/.axiom/interact` | `ax configure --setup --shell zsh --unattended` | — |
| `ax configure` | Setup/validate controller + cloud account | `ax configure --setup` | `--setup --config --unattended --shell --debug --help` |
| `ax account` | Manage cloud accounts | `ax account do` | provider name |
| `ax account-setup` | Choose provider + create ax profile | `ax account-setup` | — |
| `ax build` | Pick a Packer provisioner, bake an image | `axiom-build default` | `<provisioner> --run --legacy --ssh-key --debug --help` |
| `ax images` | Manage images / snapshots | `axiom-images ls` | `ls get rm create select` |
| `ax sizes` | Change DEFAULT instance size (CPU/RAM) — **vertical scaling** | `axiom-sizes ls` | `ls get select default` |
| `ax region` | Switch active region | `axiom-region select ams2` | `ls select` |
| `ax init` | Initialize a SINGLE instance | `ax init testy01 --size s-1vcpu-2gb` | `--run --image --region --deploy --shell --size --no-select --debug --help` |
| `ax fleet` | Deploy / extend a FLEET — **horizontal scaling** | `ax fleet testy -i 10 -r nyc1,fra1` | `-i/--instances <int> -r/--regions <csv> --image` |
| `ax select` | Set which instances exec/scp/scan act on | `axiom-select 'testy*'` | glob pattern |
| `ax ls` | List all instances + per-instance & total `$/M` cost | `ax ls` | — |
| `ax ssh` | Connect to an instance | `axiom-ssh testy01` | `--mosh/-m --just-generate --tmux --tmux-attach/-t --cache --debug` |
| `ax exec` | Run a command on one/many instances | `axiom-exec id` | `-f/--fleet -i/--instance --sshconfig -q/--quiet --cache --logs --quick --skip-preflight` |
| `ax scp` | Copy files to/from instances (`--split` shards a file across the fleet) | `axiom-scp wordlist.txt 'myfleet*':/home/op/wordlist.txt --split` | `--split --sshconfig --cache --debug` |
| `ax sync` | Copy an instance's home dir back | `axiom-sync testy01` | — |
| `ax power` | Power on/off/reboot instances & fleets | `axiom-power on 'rez*'` | `on off reboot` |
| `ax deploy` | Deploy a profile onto an instance | `axiom-deploy desktop testy01` | `<profile> <instance> --cache --remove --list --help` |
| `ax scan` | Distribute a scan across the fleet | `axiom-scan roots.txt -m subfinder -o out.txt` | see run-scans / modules refs |
| `ax rm` | Remove instance(s) — **teardown** | `axiom-rm 'testy*' -f` | `-f/--force -m/--multi` |
| `ax update` | Update Ax (`cd ~/.axiom && git pull`) | `ax update` | — |

## Cost-relevant scripts (use these to stay on budget)

- **`ax ls`** — the cost dashboard. The `$/M` column is each instance's *monthly*
  price; the footer row is the fleet total. Run it (a) right after deploy to confirm
  the bill, and (b) after teardown to confirm the total returns to `$0`.
- **`ax sizes`** — vertical scaling. Bigger size = higher `$/M`. Keep the default
  small (e.g. DigitalOcean `s-1vcpu-1gb` / `s-1vcpu-2gb`) unless a tool genuinely
  needs RAM/CPU. Going bigger multiplies the whole-fleet hourly burn.
- **`ax fleet -i <n>`** — horizontal scaling and the #1 bill risk. `n` multiplies
  cost linearly. Never deploy without first passing `scripts/ax-budget-guard.sh`.
- **`ax rm`** — the only thing that stops the meter. Ephemeral cloud instances bill
  per hour while *running*; powering off may still incur disk cost. Delete, don't park.

## Deploy profiles (`--deploy` / `ax deploy`)

Documented profiles: `desktop`, `openvpn`, `bbrf`, `wireguard`. These layer extra
config onto a base image at init time; they don't change billing by themselves but
some (desktop) imply a larger size.
