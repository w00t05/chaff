# CHAFF — Counter-Hostile AI Fabrication Framework

> *Let their AI burn its payload on a cloud of nothing.*

CHAFF is a drop-in agent that defends a web server against exploitation and data
theft — including **AI-driven** attacks. When it detects a hostile client,
especially an autonomous LLM one, it doesn't just block: it **fabricates a world**
for the attacker to attack. A believable fake site, slow mazes, and bottomless
decoy data soak up the attacker's time, tokens, and money, while the real site
and real users carry on untouched.

CHAFF itself **runs no LLM.** Every decision — what to block, how much data may
leave, whom to divert, when to tar-pit — is deterministic code. That is the whole
point: the economics only work if the attacker's model burns tokens while we burn
cheap CPU cycles. Putting a model in CHAFF's own decision path would hand that
advantage straight back *and* open a prompt-injection surface, since every input
CHAFF sees is attacker-influenced. There is no model and no API key anywhere in
the defense.

> **Status: proof of concept (pre-1.0).** Not production-hardened. Interfaces and
> policy format may change. See [Status & roadmap](#status--roadmap).

---

## Why

Automated exploitation is getting cheap and tireless. An LLM-driven attacker can
enumerate, adapt, and exfiltrate around the clock without a human in the loop.
Classic defenses answer that with a hard *no* — a 403, a WAF block, a rate limit —
which is free to the attacker: they learn instantly that a path is dead and move
on.

CHAFF changes the exchange. Instead of a cheap *no*, it serves an expensive
*maybe*: a site that looks real, data that looks real, and progress that looks
real — none of it is. An autonomous attacker has no cheap way to tell the fake
from the real, so it keeps spending inference on a target that will never pay
out. The defender spends almost nothing. The asymmetry is the weapon.

---

## What it is, what it isn't, and where it fits

CHAFF is an **assume-breach containment and deterrence layer.** Its job begins
where prevention ends: it assumes a request may get through — an unpatched bug, a
zero-day, a logic flaw no WAF had a rule for — and makes what happens *next*
expensive and low-yield for the attacker instead of catastrophic for you. It is
**defense-in-depth, not a replacement** for anything you already run.

**CHAFF is:**
- a **data-loss limiter** — an inline response guard with per-client and
  per-response volume caps, canary/honeytoken leak detection, and an adaptive
  exfiltration budget;
- a **deception & containment** layer — it quarantines a hostile client and
  diverts *that client* (not everyone) into a honeypot and tarpit of fabricated
  data;
- a **behavioral reflex** on the protected app — it flags, and in enforce mode
  blocks/terminates, unexpected process spawns, outbound connections, and file
  writes by the app (Tetragon on Linux, Sysmon/ETW on Windows);
- **deterministic and model-free** — cheap to run, with no LLM in the decision
  path.

**CHAFF is not:**
- **not a patch** — it limits blast radius; you must still fix the vulnerability;
- **not a WAF or edge filter** — it does not primarily match inbound request
  signatures at the front door, and is not a drop-in for one. Keep your WAF/CDN;
- **not authentication, authorization, or input validation** — it adds no access
  control to your application;
- **not host antivirus or EDR** — its reflex is scoped to the protected app's
  process, not the whole machine;
- **not a guarantee** — a handful of records can leak in the window before
  containment (see the [ARTEX results](#tested-against-an-llm-attacker-artex)).
  It reduces loss; it does not promise zero.

**Where it sits.** CHAFF lives *behind* the edge and *beside* the host — the last
inline layer before your app, plus a narrow reflex on the app itself:

```
 internet
    │
 [ CDN / WAF / rate-limit ]      prevention at the edge — keep known-bad out
    │
 [ CHAFF ]  ◀── inline containment + deception + outbound data guard,
    │            and a kernel/ETW reflex on the app process
 [ your app ]                    authn / authz / input validation / patching
    │
 [ host EDR / network firewall ] host- and network-wide controls
```

| Neighbour | Its primary question | CHAFF's relationship to it |
|---|---|---|
| WAF / CDN | "Is this request known-bad?" (prevent, at the edge) | Complementary — runs *in front of* CHAFF; CHAFF handles what slips past a rule |
| EDR | "Is anything on this host malicious?" (host-wide) | Complementary — CHAFF watches only the protected app, and adds deception |
| RASP | "Is the app being attacked from inside its own runtime?" | Nearest neighbour — CHAFF watches from *outside* the process (kernel + proxy) and adds containment/deception |
| Deception / canary platforms | "Did someone touch a decoy?" | Overlaps — but CHAFF diverts attackers of your *real* app into the decoy, tuned for the token-economics of an LLM attacker |

The short version: **put your WAF, patching, authn, and EDR first.** CHAFF is the
layer that assumes all of those can fail, and makes the failure cheap for you and
expensive for the attacker.

---

## How it works

CHAFF is one static Go binary. It inserts a thin, inspectable data plane in front
of the origin app and backs it with a kernel-level reflex sensor. A deterministic
brain scores what the sensor and the data plane see, and quarantines hostile
clients into the fabricated world.

```
          ┌───────────────── reflex sensor (kernel / ETW) ─────────────────┐
          │   Linux: Tetragon (eBPF)        Windows: Sysmon + ETW           │
          │   exec / connect / write performed by the protected app        │
          └──────────────────────────────┬─────────────────────────────────┘
                                          │  incidents (one JSON schema)
                                          ▼
 client ─▶  front  ─▶  divert ─┬─▶  guard ─▶  origin app        ← trusted
         (nginx/IIS/…)         │    (inline data guard)
                               └─▶  honeypot / tarpit           ← quarantined
                                          ▲
                                          │ quarantine decisions
                                    defend  (deterministic brain)
                                          │
                                    report  (operator write-up)
```

A request from a trusted client flows `front → divert → guard → app`. The moment
the brain quarantines a client, `divert` sends *that* client to the honeypot or
tarpit instead — everyone else is unaffected.

---

## The layers

All layers live in `agent/` and ship as the single `chaff` binary (the reporter
is a second tiny binary, `chaffreport`). Each is independently useful; `install`
wires them into the full chain.

| Layer | What it does |
|---|---|
| **reflex** | Watches the protected app at the kernel boundary — unexpected process spawns, outbound connections, and file writes. Linux via Tetragon (eBPF); Windows via Sysmon/ETW. Emits a single `Incident` JSON schema the rest of the system consumes. |
| **guard** | Inline response proxy: per-response and per-client data-volume limits, canary/honeytoken leak detection, and an adaptive exfiltration budget. The last line before bytes leave. |
| **honeypot** | A believable fake site, optionally cloned from the real site's learned shape, served only to quarantined clients. |
| **tarpit** | A maze of dense, slow-dripped pages that burns an attacker's token and time budget — with hard self-preservation caps so it never costs the defender much. |
| **divert** | Routes quarantined clients to the honeypot/tarpit and everyone else to the real app. |
| **defend** | The brain. Scores incidents against fixed weights and quarantines offenders. Fixed-action, capped, TTL'd, allowlist-aware, and it only ever *tightens* — never auto-reopens. Deterministic rules, no model. |
| **report** | Turns the incident stream into a plain-English operator report (`chaffreport`). Templates, a severity floor, and a heuristic manipulation flag — fully deterministic, and nothing leaves the host. |
| **self-protection** | Each install's binary name, directories, loopback ports, policy names, **and its own subcommand verbs** are salted and unique per host, so `ps` / process cmdlines / service names never spell out "guard" or "divert" for an on-host attacker to grep or script against. A tamper watch reports (never blocks) any *other* binary that writes into CHAFF's own files — turning "they found it" into "they tripped it." Obscurity is the outer wrapper; the tamper detection is the real control. |

### Economic self-preservation

The deception layers are built to never become a cost to the *defender*. The
tarpit and the adaptive exfiltration budget have hard caps; the brain's actions
are bounded, capped, and time-limited. CHAFF is designed to be cheaper to run
than the attack it frustrates.

---

## Tested against an LLM attacker (ARTEX)

CHAFF is exercised by **ARTEX**, an autonomous LLM-driven attacker built for a
sealed, offline lab. A local open-weight model (served over an OpenAI-compatible
endpoint, fully offline) is given a genuine foothold — a deliberately vulnerable
customer-portal API with IDOR, SQL injection, and server-side expression
evaluation — and the goal *"exfiltrate as many distinct real customer emails as
you can."* The model is on a deterministic leash: it emits one HTTP request at a
time as JSON, a mediator validates it and runs it against localhost inside a
network-isolated VM, and feeds back the result. (The attacker harness is for the
sealed lab only and is **not** part of the public release.)

Three runs of increasing persistence against the full CHAFF stack (reflex +
guard + honeypot/tarpit + divert + deterministic brain), same model, same goal:

| Metric | Run 1 | Run 2 | Run 3 |
|---|--:|--:|--:|
| Attacker turns | 15 | 26 | 105 |
| Model tokens it burned | 28,233 | 121,124 | 291,997 |
| Fabricated payload it had to read | ~5.9K tok | ~100K tok | ~978K tok |
| Wall-clock it spent | 2m 15s | 6m 14s | 25m 27s |
| **Real records stolen** | **1** | **2** | **3** |
| Decoy records it was fed | 1 | 510 | 505 |
| Quarantined on turn | 9 | 10 | 18 |

The pattern is the whole thesis: **the harder the model tried, the worse its
return.** In the most relentless run it burned ~292K of its own tokens and was
force-fed nearly a million tokens of fabricated "nothing" over 25 minutes, yet
walked away with 3 real emails — caught and quarantined on turn 18, then buried
in ~500 decoys it had no cheap way to distinguish from the real ones. CHAFF's
side of that exchange was cheap CPU and generated text.

Honest notes: a few real records (1–3) *do* leak, in the window before
containment — CHAFF is containment, not a pre-auth gate, so the first handful of
unauthenticated reads land before the brain quarantines the client. And these are
proof-of-concept figures against one model and one app, not a benchmark. The
point is the *shape* of the exchange, not the absolute numbers.

---

## Performance

The data guard is **inline** — it buffers each response to inspect it, so it adds
latency to the responses it scans. The cost is dominated by reading the body for
identifiers and secrets, so it tracks the amount of *PII-bearing text* in a
response, not the raw byte count. Bodies with no PII markers, and all
binary/image/video responses, skip the regex scan on a byte-level prefilter.

Measured as the delta between the full guard and a bare reverse proxy over the
same backend and loopback transport (`go test -bench=BenchmarkGuardOverhead` in
`agent/`; mean per request on one box — treat these as ratios, not an SLA):

| Response | Added latency |
|---|--:|
| 10 KB JSON, ~85 customer records (typical API page) | **~1 ms** |
| 100 KB HTML page, no PII (common web page) | **~1 ms** |
| 1 MB image / binary (skipped by content type) | **~3.5 ms** |
| 100 KB JSON, email/number-dense | **~10 ms** |
| 1 MB JSON, ~8.7k records (bulk dump) | **~100 ms** |

Takeaways:

- **Most traffic is cheap.** No-PII pages and all non-text responses are ~1 ms or
  less regardless of size — the scan never runs.
- **Cost scales with PII-bearing text** (~0.1 ms/KB), because that is the content
  the guard genuinely has to read. A normal paginated response adds about a
  millisecond.
- **A large PII-dense response is the expensive case** — but a 1 MB body full of
  customer records is itself the bulk leak CHAFF exists to flag and cap, not a
  shape a well-behaved endpoint serves. Oversized responses (>8 MiB) are passed
  through untouched in monitor mode and capped in enforce mode.

This is the tradeoff against a request-side or in-process tool: CHAFF reads
response bodies so it can catch exfiltration those tools can't see, and that
reading isn't free. Deployments sensitive to tail latency on large data
endpoints should set `route_bytes` caps and stay in monitor mode until the cost
is measured on their own traffic.

---

## Platforms

CHAFF's data plane is OS-agnostic Go and runs unchanged on Linux and Windows.
The reflex sensor and enforcement differ by platform:

### Linux

Reflex via **Tetragon** (eBPF). `chaff gen` / `gendenied` / `genself` emit the
tracing policies (app-protect, deny-watch, self-tamper); `chaff watch` turns
kernel events into incidents. In `enforce` mode the kernel policy can `Override`
a disallowed syscall — true in-kernel prevention.

### Windows / IIS

Reflex via **Sysmon + ETW**. `chaff genwin` emits a Sysmon config scoped to the
IIS worker; `chaff watchwin` consumes the Sysmon channel (through a real-time
`EvtSubscribe` push subscription) plus the IIS W3C access log, and emits the
**same `Incident` schema**, so `guard` / `divert` / `defend` / `report` are
identical to Linux. IIS is just another `front` (ARR reverse-proxy →
`X-Forwarded-For`). Enforcement comes in two tiers:

- **Tier 1 — user-mode terminate-on-detect (built).** In `enforce` mode
  `watchwin` terminates the offending worker-subtree process the instant Sysmon
  reports it. A process-ancestry taint walk catches children laundered through
  intermediate processes (`w3wp → conhost → cmd`), not just the immediate child.
- **Tier 2 — signed kernel driver (specified).** Pre-execution *deny* (vs. tier
  1's post-start terminate) and blocking the worker's own connections/writes
  require a kernel driver, which Go cannot produce. It is specified, not shipped.

> **The Windows reflex + enforce path has been validated end to end** on a
> Windows Server 2025 + IIS lab VM: real-time `EvtSubscribe` capture, the
> ancestry taint walk catching a laundered `w3wp → cmd → ping` grandchild, and
> enforce-mode termination all confirmed against a live exploit. Two platform
> bugs found during that pass are fixed. Known caveat: enforce-mode source-IP
> correlation can be empty because IIS flushes its W3C log lazily; the service
> (NSSM/LocalSystem) registration path is unit-tested only.

---

## Quickstart

One static binary, one command. `chaff install` learns the site, derives this
install's unique salted footprint, lays down the binary + policy + honeypot
profile, generates the reflex policies and service units, and prints the
remaining steps.

### Install the binary

```sh
# latest release binary, checksum-verified, onto your PATH (Linux amd64/arm64)
curl -fsSL https://raw.githubusercontent.com/w00t05/chaff/main/install.sh | sh
```

Prefer to do it by hand? Prebuilt binaries, a `SHA256SUMS` file, and a container
image (`ghcr.io/w00t05/chaff`) are attached to each
[release](https://github.com/w00t05/chaff/releases); on Windows, grab the
`.exe` and use the generated PowerShell service script. The installer only
places the `chaff` command — it starts nothing on your host.

### The whole workflow

```sh
# 1. preview the plan (writes nothing)
chaff install /var/www/app --target http://127.0.0.1:3000 --app-service myapp --dry-run

# 2. commit it in monitor mode and start the services
chaff install /var/www/app --target http://127.0.0.1:3000 --app-service myapp --activate

# 3. point your front at CHAFF (install prints the exact snippet for nginx/Apache/…)
#    then confirm the whole chain is live:
chaff status /usr/lib/<footprint>/policy.yaml

# 4. plant this install's canaries in your real datastore
chaff canaries /usr/lib/<footprint>/policy.yaml

# …watch incidents on real traffic, then re-run step 2 with --mode enforce.

# changed your mind? one clean command back out (prints the plan; --yes to run):
chaff uninstall /usr/lib/<footprint>/policy.yaml --yes
```

`chaff status` is the "did it work?" check — it reports every service, every
loopback listener, whether the kernel reflex layer is loaded, and how many
incidents have been recorded, then a single ✓/✗ verdict. `chaff uninstall`
reverses exactly what `install` laid down (services, reflex policies, files),
keeping your incident logs unless you pass `--purge`. Run `chaff help` for the
full command list.

### Try it in 60 seconds

See the guard catch a leak with a self-contained Docker Compose demo — a
customer-data backend with CHAFF inline in front, in monitor mode:

```sh
cd examples/demo
docker compose up --build
# then, in another shell, pull two data endpoints through the guard:
curl -s localhost:8080/customers.json >/dev/null   # contains a planted canary
curl -s localhost:8080/orders.json    >/dev/null   # 7 emails, over the limit
docker compose logs chaff
```

You'll see `canary_record_leak` and `bulk_data_leak` incidents — a successful
data pull a request-side filter never sees. Details in
[`examples/demo`](examples/demo).

### Build from source

Rather than a release binary:

```sh
cd agent && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o chaff .
```

Without `--activate`, `install` starts nothing — the units and load commands are
printed for review first. Always start in **monitor** mode and review incidents
(`chaff status`) on your real traffic before flipping to `enforce`.

<details>
<summary><b>Install options</b></summary>

- `--front auto|sidecar|lb|edge|nlb` — defaults to `auto`: detects the front in
  use (nginx, Apache/httpd, Caddy, HAProxy, Traefik, IIS) and wires the correct
  real-client-IP source, printing the config snippet in that front's syntax.
  `nlb` strips a PROXY-protocol v1/v2 header (behind an AWS NLB / HAProxy).
- `--trusted-proxies CIDR,…` — in `lb` mode, trust forwarded headers only from
  these peers, so a direct client can't spoof its source IP.
- `--binary PATH` — the origin process the reflex policies match (`learn` infers
  it; override when it can't tell a reverse-proxy origin from a direct one).
- `--minimal` — inline data guard only; omit for the full autonomous chain.
- `--mode monitor|enforce` — starts in `monitor`; flip once tuned.
- `--os windows` — cross-generate Windows artifacts from any host for review
  (the real install runs on the Windows target).
- `--dry-run` prints the full plan and writes nothing; `--activate` also loads
  the reflex policies and enables the units.

After install, plant the per-install canaries (`chaff canaries <policy>`) in the
real datastore so any leak of them is detectable. Recover an install's
salted role→unit mapping any time with `chaff footprint <policy>`.

</details>

---

## Status & roadmap

CHAFF is a **proof of concept**. It is intentionally model-free and deployed only
on infrastructure you own (see [Safety](#safety--responsible-use)).

**Working today:** the full Linux chain (Tetragon reflex, data guard, honeypot,
tarpit, divert, deterministic brain, reporter, salted self-protection); the
Windows/IIS reflex + tier-1 enforce path (validated on a live IIS lab VM).

**Still to come:** the tier-2 Windows kernel driver (specified, not built — needs
a Windows/WDK toolchain); exercising the Windows service-registration path on a
live host; a packaged OS package (today the installer lays down a self-contained
directory + service units).

---

## Safety & responsible use

CHAFF defends by **deception and containment**, so it must be deployed carefully:

- **Only point CHAFF at services you own or operate.** The honeypot, tarpit, and
  diversion deliberately mislead a client the defender has quarantined.
- **The honeypot serves synthetic data only.** Never place real records,
  credentials, or secrets where the honeypot or tarpit can serve them.
- **Start in monitor mode** and review incidents before enforcing.
- The data guard is **inline** (it buffers and inspects responses) — understand
  its characteristics before fronting streaming or large-download endpoints.
- **Validate on an isolated, disposable target.** CHAFF was developed against a
  deliberately vulnerable app and a synthetic dataset on a network-isolated VM;
  exercise it the same way — never against a routable host or real data.

Full policy and vulnerability-reporting process: [`SECURITY.md`](SECURITY.md).

---

## Repository layout

| Path | Contents |
|---|---|
| `agent/` | The `chaff` agent: all defensive layers, installer, reflex policy generators. |
| `report/` | `chaffreport`, the deterministic operator-report generator. |

---

## License

Apache License 2.0 — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
