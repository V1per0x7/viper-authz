# architecture

![viper-authz architecture](assets/architecture.png)

a spec or HAR file gets parsed into an operation graph that holds no request values. `replay.py` sends each request as each caller inside `ScopePolicy`. `oracle.py` compares what came back and picks a verdict. code is in [`src/viper_authz/`](../src/viper_authz/).

| module | what it does |
|---|---|
| `contracts.py` | frozen dataclasses, `Verdict` and `ProofTier`, `ScopePolicy`, request budgets |
| `operation_graph.py` | turns URLs into `{param}` templates and gives each operation a stable id |
| `graph_synthesis.py` | OpenAPI 3.x parser plus a HAR linker that tracks where handles come from |
| `operation_binding.py` | copies request bodies and puts the target handle in |
| `replay.py` | HTTP replay with no proxies and no redirects |
| `oracle.py` | `CSNIOracle` read and write logic |
| `baselines.py` | the three comparison oracles |
| `privacy.py` | strips secrets and hashes witnesses with HMAC-SHA256 |
| `verifier.py` | offline bundle check and the live runners |
| `scenario.py` | declarative YAML/JSON live scenario loader and login/auth hook support |
| `sarif.py` | SARIF 2.1.0 formatter for CI code scanning |
| `lab_server.py` `benchmark.py` | loopback test server and the 24 scenario runner |
| `cli.py` | the `viper-authz` command (`check`, `verify-live`, `verify-bundle`, `benchmark`) |

## the model

an endpoint maps a caller and maybe an object handle to a response. a read check sends four requests. victim on their own object. attacker on the victim's object. anonymous on the victim's object. attacker on their own object.

$$
o : \mathrm{Subject} \times \mathrm{Handle}^{?} \to \mathrm{Response}
\qquad
R_V = o(V, r_V),\quad R_{A \to V} = o(A, r_V),\quad R_\varnothing = o(\varnothing, r_V),\quad R_{A \to A} = o(A, r_A)
$$

$R_{A \to A}$ is optional. with it you get 4-view mode. without it you get 3-view mode which needs more evidence to confirm a leak.

leaves that also show up for anonymous or in the attacker's own response get removed. what's left are the witnesses.

$$
\mathcal{W}_V = \bigl\{ (p, v) \in \mathrm{InfLeaves}(R_V) \;:\; v \notin \mathrm{Values}(R_\varnothing \cup R_{A \to A}) \ \text{and}\ \mathrm{skel}(v) \notin \mathrm{Values}(R_\varnothing \cup R_{A \to A}) \bigr\}
$$

if a witness shows up in $R_{A \to V}$ it's a BOLA. values get matched against every scalar in the other responses no matter the path so renamed fields still get removed.

all the oracle equations in one place:

![formal model](assets/eq_formal_model.png)

## which JSON leaves count

`_decompose_json` walks the body down to depth 12 and up to 100 items per array. it emits `(path, value)` pairs and then filters them.

- per-request fields are skipped everywhere. `request_id` `trace_id` `timestamp` `created_at` `updated_at` `nonce` `csrf_token` `etag` and similar
- envelope keys like `ok` `success` `status` `message` `error` `version` never count as witnesses
- `null` and booleans are dropped. so are strings under 4 chars and integers under 10 unless the key is an identity field like `email` `username` `owner` `user_id`
- strings of 8+ chars with a digit and a separator also get a skeleton with only `[a-z0-9]` left. that way `+1-555-849-2011` matches `15558492011`

## read decisions

![decision flow](assets/decision_flow.png)

gates run in order and the first one that matches wins.

1. transport failed or a gateway sent 0/502/503/504 → `unresolved_transport`. victim couldn't read their own object or the body isn't JSON → `blocked_missing_fact`
2. attacker got 401/403/404/405/410/422 or a login redirect or a GraphQL 200 with `errors` and empty `data` → `non_vulnerable_enforced`
3. shared cache headers like `Cache-Control: public` or `s-maxage` or `Age > 0` or a CDN hit → `unresolved_shared_cache`
4. anonymous covers 85% or more of the victim's leaves → `public_by_design`
5. a list with several users' records or any collection in 3-view mode → `blocked_missing_fact`. attacker's id in an ACL field like `acl` `shared_with` `members` → `shared_collaborative`
6. work out $\mathcal{W}_V$. empty → `blocked_missing_fact`. a witness leaked into $R_{A \to V}$ → `confirmed_bola`. nothing leaked and $R_{A \to V}$ matches $R_{A \to A}$ on 70% or more of paths → `non_vulnerable_self_scoped`

in 3-view mode step 6 wants two leaked witnesses. one is enough if it's an identity field or has digits or `@` or spaces or is 8+ chars with at least 2.2 bits of entropy.

in 4-view mode a list that's the same for everyone gives no witnesses. a per-user list keeps the victim's entries.

### BFLA

function level checks have no object handle. the victim is privileged (an admin say) and the attacker isn't. gates 1 to 4 work the same. witnesses are leaves of the admin response that anonymous doesn't get. shape overlap between the two logged-in responses is

$$
\kappa_V = \frac{\lvert \mathrm{TypePaths}(R_V) \cap \mathrm{TypePaths}(R_A) \rvert}{\max(\lvert \mathrm{TypePaths}(R_V) \rvert,\ 1)}
$$

anonymous denied plus either a leaked witness or $\kappa_V \ge 0.65$ with a non-empty attacker response gives `confirmed_bfla` at tier 3. there are only two privilege levels so check multi-level roles in pairs.

### thresholds

0.85 for public overlap. 0.70 for self-scoped. 0.65 for shape overlap. 2.2 bits for entropy. they're constants in [oracle.py](../src/viper_authz/oracle.py) and not settings. they were picked on the lab scenarios and haven't been checked on a held-out set.

## write decisions

a write check needs a canary value $c$. it also needs a way to read victim and attacker state and a request that puts the victim's state back.

1. read both states and make sure $c$ isn't already there
2. send the write as the attacker at the victim's handle. denied → `non_vulnerable_enforced`
3. read both states again
4. run the restore and read again. the finding records `cleanup_verified`

$$
\Delta_V(c) \iff c \in \mathrm{Values}(S_V^{\mathrm{post}}) \setminus \mathrm{Values}(S_V^{\mathrm{pre}})
\qquad
\Delta_A(c) \iff c \in \mathrm{Values}(S_A^{\mathrm{post}}) \setminus \mathrm{Values}(S_A^{\mathrm{pre}})
$$

victim state changed → `confirmed_bola_write`. only attacker state changed → `non_vulnerable_self_scoped`. nothing changed → `non_vulnerable_enforced`.

some fields never come back in a read. passwords for example. for those you run your own probe like a login with the canary password and set `victim_mutated_override` or `peer_mutated_override`.

writes have no anonymous control. anonymous reading something means it's public. anonymous changing someone's object is still a bug so it's `confirmed_bola_write`.

`DELETE` isn't blocked. it runs whenever `ScopePolicy` allows state-changing methods and a cascading delete usually can't be undone with a `PUT`. only run those on seeded records or a throwaway database.

## verdicts

ten verdicts in three groups. only findings count as bugs. abstentions never count as true negatives.

| verdict | group | meaning |
|---|---|---|
| `confirmed_bola` | finding | victim-only data reached the attacker and anonymous was denied |
| `confirmed_bola_write` | finding | the attacker's write changed the victim's state |
| `confirmed_bfla` | finding | unprivileged caller got the privileged response and anonymous was denied |
| `non_vulnerable_enforced` | safe | denied or the write did nothing |
| `non_vulnerable_self_scoped` | safe | handle ignored and the caller got their own record |
| `public_by_design` | safe | anonymous sees 85% or more of the same data |
| `shared_collaborative` | safe | attacker is in the object's ACL |
| `unresolved_shared_cache` | abstain | shared cache headers |
| `unresolved_transport` | abstain | network error or gateway status |
| `blocked_missing_fact` | abstain | no baseline or non-JSON or not enough witnesses |

the proof tier says what evidence a verdict is based on. tiers 1 and 2 are unused and kept for single-request heuristics.

| tier | evidence |
|---|---|
| `tier5_causal_write_restore` | before and after state with a restore |
| `tier4_causal_4view` | four views including the attacker's own object |
| `tier3_three_view_singleton` | three views with the stricter witness rule or a BFLA check |
| `tier0_no_proof` | abstentions and public routes and plain denials and all baselines |

the baselines return the same verdict strings so all four get scored the same way. Naive-200 says `confirmed_bola` or `confirmed_bfla` on any 2xx and `non_vulnerable_enforced` otherwise. Similarity-70% adds `public_by_design` at 0.85 similarity to anonymous and `blocked_missing_fact` under 0.70. "exact" counts rows where the verdict matches the expected one.

## safety

- `ScopePolicy` defaults to loopback only and GET/HEAD/OPTIONS only. URLs with credentials in them get rejected before any socket opens
- `ExactReplayExecutor` ignores proxy env vars and never follows redirects. it won't send a non-GET request unless the exact method and body were captured. an empty body `""` is fine so bodyless `DELETE` works
- `privacy.py` strips bearer tokens and cookies and API keys and JWTs and query values from output. confirmed findings record the leaked JSON paths alongside masked previews (`74***ce`) and HMAC-SHA256 witness digests keyed per victim. `auth_command` hooks in `scenario.py` require an explicit `--allow-auth-hooks` flag
