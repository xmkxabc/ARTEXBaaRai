# Virtual patch loop

`virtualpatch/` closes the window between "a bypass is confirmed" and "the source
patch is deployed". Review, regression and staged rollout take days to weeks; a
virtual patch is a WAF rule derived from the bypass itself, so it can be live in
minutes.

The design follows the adaptive-defence loop in *Defending Against Cairn and
ARTEX*: an attack engine keeps probing, a synthesiser turns each real bypass
into a narrow rule, a shadow replay over normal traffic gates activation on
zero false blocks, and the rule set is re-probed until nothing gets through.

## The loop

| step | what happens | gate |
|---|---|---|
| 1. Probe | the attack engine returns the exchanges that still succeed | — |
| 2. Synthesise | each sample becomes a candidate rule | a sample with no request-side signature is **skipped**, never guessed at |
| 3. Shadow | the candidate runs against the normal-traffic corpus, detection only | **0 false blocks** and a healthy service, otherwise the rule is rejected |
| 4. Activate | approved rules are hot-reloaded into the enforcement point | activation must be reversible |
| 5. Retest | the engine probes again with the rules live | loop until no bypass, budget spent, or no new rule can be derived |

A round that derives no *new* rule stops the loop. Rule identity is a content
fingerprint, so re-proposing the same patch cannot inflate the rule set.

## What a rule looks like

A rule is a conjunction of conditions over the request: route (exact path, or a
per-segment regex when the path template has placeholders such as `{n}`),
method, and the single argument or header that carried an observed payload
marker. The marker table covers injection-style classes (SQLi, XSS, traversal,
RCE, SSRF, deserialization, LFI, SSTI). Classes with no request-side signature —
IDOR, auth bypass, business logic — are skipped by design: a WAF cannot see
them, and a rule that pretends to is a false positive waiting to happen.

## Commands

Single offline round — synthesise, shadow-validate, report:

```
go build ./cmd/artex-virtualpatch

artex-virtualpatch \
  -samples bypass.jsonl \        # JSON array or JSONL of samples
  -corpus  normal.har \          # .har or .jsonl of normal traffic
  -out     rules.json \
  -modsec  virtualpatch.conf \
  -ledger  decisions.jsonl \
  -base-id 100000 \
  -reviewer "alice"
```

Full loop against a live target — the gate goes in front of the application, the
recorded bypasses are replayed through it, and each round derives, validates and
activates rules until nothing gets through:

```
artex-virtualpatch -loop \
  -samples bypass.jsonl -corpus normal.har \
  -target  http://127.0.0.1:8080 \
  -gate    127.0.0.1:18080 \
  -max-rounds 8 \
  -out rules.json -modsec virtualpatch.conf -ledger decisions.jsonl
```

Add `-serve` to keep the gate running with the final rules until Ctrl-C: a
temporary patch for the window in which the source fix is still in review.

Exit codes: `0` everything passed (loop converged and every retested finding is
`fixed`); `1` a rule was rejected, nothing could be patched, the loop did not
converge, or a finding still reproduces (`-strict=false` to only report); `2`
usage or I/O error.

Sample line:

```json
{"id":"s-1","vuln_class":"sqli","finding_id":42,
 "request":{"method":"GET","url":"https://shop.example.com/search/42?q=1'%20union%20select%20username--"},
 "evidence":"sql error in response"}
```

## Inputs from ARTEX findings

`findingpatch/` feeds the loop from ARTEX's own evidence chain instead of from
files:

| ARTEX side | loop side |
|---|---|
| bindings with role `proof` / `verification` | bypass samples (`Source.Samples`) |
| bindings with role `baseline` | the normal-traffic corpus (`Source.Corpus`) |
| preserved request body (`evidence.Store.OpenBody`) | the sample body, byte for byte |
| recorded request head | method, raw target and the headers an authenticated replay needs |

```
artex-virtualpatch -loop -findings 42,43 \
  -data-dir /var/lib/artex \
  -target   http://127.0.0.1:8080 \
  -retest-report retest.md
```

The command connects to the same PostgreSQL database as the server
(`ARTEX_PG_DSN`, or the config file) and loads the at-rest key
(`ARTEX_SECRET_KEY`, else `<key dir>/secret.key`): evidence heads are encrypted,
so without the key the bound traffic cannot be read and the run fails instead of
replaying nothing. Bodies come from `<data-dir>/evidence`. Everything is
read-only — no finding, retest row or handling status is written.

A binding that cannot be turned into a replayable request is reported as a skip,
never guessed at; an unusable *baseline* binding fails the corpus load, because a
silently short corpus would let a false-positive rule through the shadow gate.

After the loop, each finding is retested through the gate that now carries the
final rules, in the verdict vocabulary of ARTEX's retester agent:

| verdict | bar |
|---|---|
| `reproduced` | at least one recorded proof request still got through |
| `fixed` | every proof request was refused by the enforcement point, at least one baseline request was replayed, and none of them was refused |
| `inconclusive` | a request could not be sent; a proof request was answered without reproducing and without being refused; there is no baseline binding; or the patch also refuses normal traffic |

The evidence is rendered as the Markdown `record_finding_retest_result` expects,
negative control included. It is **not** filed automatically: a machine retest
does not create a retest conversation, and moving a finding to "Fixed" stays a
human decision. A refused request proves the enforcement point refused it, not
that the underlying defect is gone.

## The enforcement point

`Gate` is a minimal reverse proxy that refuses requests matching an active rule
(`403` plus `X-Virtual-Patch: <rule id>`) and forwards everything else
untouched. `GateActivator` makes activation a hot rule swap. It exists so the
loop can be closed and measured without an external WAF; the same rules render
as a ModSecurity fragment for deployments that already have one.

`ReplayAttacker` re-sends the recorded bypass requests through the gate every
round and returns the ones that still get through. The path and query are
replayed byte-for-byte from the sample, because an exploit that survives only in
its encoded form is exactly the case a virtual patch has to cover.
`DefaultBypassDetector` counts only the gate's own refusal as a block;
`MarkerBypassDetector("user: admin")` expresses a target-specific success
condition instead. `Replay` returns one `Outcome` per sample — refused, still
bypassing, or not sent — which is what a retest needs; `Probe` is the loop's
narrower view of the same run.

## Wiring a different attacker

`Engine` takes three collaborators, so a live ARTEX run can replace the replay:

- `Attacker` — re-probe after activation. An ARTEX task with the retester, or a
  scheduled re-run of the same scope, fits here; `Probe` returns the exchanges
  that still succeed. `findingpatch` covers the evidence-driven half of this
  today: it replays the finding's own proof traffic rather than re-attacking.
- `Activator` — hot-reload into the enforcement point (ModSecurity, a reverse
  proxy, an application firewall). `Deactivate` is the rollback path.
- `Corpus` — normal traffic. Its quality decides the quality of the gate: a
  corpus that does not cover the application's real traffic cannot prove a rule
  is safe.

## Accepted limits

- **The gate proves what the corpus covers.** A rule can still break a route
  the corpus never exercised; the gate is only as good as the replay set.
- **No signature, no patch.** Business-logic findings are reported, not
  virtual-patched, and a loop that cannot derive a new rule stops and says so
  instead of converging on a guess.
- **A rule is a fingerprint of one bypass shape.** It does not generalise to
  variants the sample did not show. `ReplayAttacker` only re-sends the recorded
  seeds; finding new variants is a real attacker's job.
- **Rules are anchored to observed payloads.** A marker shorter than
  `-min-token-len` is refused rather than widened.
- **The gate reads at most 2 MiB of a request body** for matching; a larger body
  is still forwarded in full, but body conditions cannot see past the cap.
- **A rule that cannot be evaluated is skipped, not applied** (`Gate.Errors()`
  counts it): a broken rule must not become an outage.
- **The gate is a temporary enforcement point**, not a WAF replacement: no
  rate limiting, no TLS termination, no rule-set management. Use the ModSecurity
  fragment for a permanent deployment.
- **ModSecurity output escapes quotes, not regex backslashes.** Review a
  generated `@rx` value before deploying it, as with any generated config.
- **Argument names match case-sensitively**, as WAF engines do.

## Verification

`go test ./virtualpatch/...` covers rule validation, fingerprint identity,
matching over query, urlencoded and JSON arguments, synthesis and its skip
paths, ModSecurity chaining and escaping, the shadow gate, the loop's
convergence, rejection and no-progress stops, per-sample replay outcomes, and an
end-to-end run through the gate against a vulnerable test backend.

`go test ./findingpatch/...` covers the evidence conversion (raw target, headers,
bodies, role selection, skips, truncation) and every retest verdict — reproduced,
fixed, inconclusive for a refused control, for a missing baseline and for an
unreachable enforcement point. It runs against fakes, so no PostgreSQL and no
evidence store are needed; the store round trip itself is exercised by the
existing `db`/`evidence` tests.
