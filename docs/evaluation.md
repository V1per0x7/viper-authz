# evaluation

tested over loopback HTTP on stock copies of each target. scripts are in [benchmarks/](../benchmarks/).

![benchmark results](assets/benchmarks.png)

## scoring

![metric definitions](assets/eq_eval_metrics.png)

abstentions (`blocked_missing_fact` and `unresolved_*`) get their own column and never count as true negatives. an abstention on a vulnerable row hurts recall and one on a safe row hurts the false positive rate. zero denominators show as N/A. "exact" means the verdict has to match the expected one so `non_vulnerable_enforced` on a public endpoint is still a miss.

VAmPI and DVGA only have 4 vulnerable rows from 3 bugs and no real BFLA. the F1 there comes from that small sample. the other 11 positives are in the built-in lab.

## harness setup

the library parses the spec and builds the graph from HAR. it also replays requests and picks the verdict. each harness adds the target-specific setup you'd need to write yourself too:

- make accounts and log in for tokens
- seed objects to test against
- pick canary values the target accepts
- write probes for fields that never get read back like passwords
- write the restore request for each write

## OWASP VAmPI

tested on `vulnerable=1` and the patched `vulnerable=0`. 16 checks and 96 requests. all 6 write rollbacks verified. script is [vampi.py](../benchmarks/vampi.py).

the OpenAPI parser read all 14 operations (6 behind auth) from `openapi3.yml`. HAR synthesis linked 4 handle edges across 5 operations without storing any values. the harness registers `alice` and `bob` and seeds two books. it uses `.com` canary emails because the patched build rejects `.test` with a 400. password changes get checked by logging in with the canary.

| oracle | TP | FP | TN | FN | Abst | Prec | Rec | F1 | FPR | Exact |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| viper-authz | 2 | 0 | 14 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | 16/16 |
| Similarity-70% | 2 | 5 | 9 | 0 | 0 | 0.286 | 1.000 | 0.444 | 0.357 | 11/16 |
| Naive-200 | 2 | 11 | 3 | 0 | 0 | 0.154 | 1.000 | 0.267 | 0.786 | 5/16 |
| VIPER-v1 | 0 | 0 | 3 | 0 | 13 | N/A | 0.000 | 0.000 | 0.000 | 3/16 |

in `vulnerable=0` the `PUT /users/v1/{username}/password` route ignores `{username}` and changes the caller's own password. it still returns 204. Naive-200 and Similarity-70% call that a BOLA. viper-authz sees the attacker's state change and not the victim's so it says `non_vulnerable_self_scoped`. VIPER-v1 misses both bugs. the book fields don't match its UUID or email patterns and the password write has no body.

<details>
<summary>per-mode totals</summary>

| mode | oracle | TP | FP | TN | FN | Abst | Prec | Rec | F1 | FPR | Exact |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| vulnerable=1 | viper-authz | 2 | 0 | 6 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | 8/8 |
| vulnerable=1 | Similarity-70% | 2 | 2 | 4 | 0 | 0 | 0.500 | 1.000 | 0.667 | 0.333 | 6/8 |
| vulnerable=1 | Naive-200 | 2 | 5 | 1 | 0 | 0 | 0.286 | 1.000 | 0.444 | 0.833 | 3/8 |
| vulnerable=1 | VIPER-v1 | 0 | 0 | 1 | 0 | 7 | N/A | 0.000 | 0.000 | 0.000 | 1/8 |
| vulnerable=0 | viper-authz | 0 | 0 | 8 | 0 | 0 | N/A | N/A | N/A | 0.000 | 8/8 |
| vulnerable=0 | Similarity-70% | 0 | 3 | 5 | 0 | 0 | 0.000 | N/A | N/A | 0.375 | 5/8 |
| vulnerable=0 | Naive-200 | 0 | 6 | 2 | 0 | 0 | 0.000 | N/A | N/A | 0.750 | 2/8 |
| vulnerable=0 | VIPER-v1 | 0 | 0 | 2 | 0 | 6 | N/A | N/A | N/A | 0.000 | 2/8 |

</details>

<details>
<summary>all 16 VAmPI rows</summary>

| mode | endpoint | expected | viper-authz | Naive-200 | Similarity-70% | VIPER-v1 | cleanup |
|---|---|---|---|---|---|---|---|
| 1 | `GET /books/v1/{book_title}` | confirmed_bola | ✓ | confirmed_bola | confirmed_bola | blocked_missing_fact | |
| 1 | `PUT /users/v1/{username}/password` | confirmed_bola_write | ✓ | confirmed_bola_write | confirmed_bola_write | blocked_missing_fact | yes |
| 1 | `PUT /users/v1/{username}/email` | non_vulnerable_self_scoped | ✓ | confirmed_bola_write | confirmed_bola_write | blocked_missing_fact | yes |
| 1 | `GET /me` | non_vulnerable_self_scoped | ✓ | confirmed_bola | confirmed_bola | blocked_missing_fact | |
| 1 | `GET /books/v1` | public_by_design | ✓ | confirmed_bola | public_by_design | blocked_missing_fact | |
| 1 | `GET /users/v1` | public_by_design | ✓ | confirmed_bola | public_by_design | blocked_missing_fact | |
| 1 | `GET /users/v1/{username}` | public_by_design | ✓ | confirmed_bola | public_by_design | blocked_missing_fact | |
| 1 | `DELETE /users/v1/{username}` | non_vulnerable_enforced | ✓ | non_vulnerable_enforced | non_vulnerable_enforced | non_vulnerable_enforced | yes |
| 0 | `GET /books/v1/{book_title}` | non_vulnerable_enforced | ✓ | non_vulnerable_enforced | non_vulnerable_enforced | non_vulnerable_enforced | |
| 0 | `PUT /users/v1/{username}/password` | non_vulnerable_self_scoped | ✓ | confirmed_bola_write | confirmed_bola_write | blocked_missing_fact | yes |
| 0 | `PUT /users/v1/{username}/email` | non_vulnerable_self_scoped | ✓ | confirmed_bola_write | confirmed_bola_write | blocked_missing_fact | yes |
| 0 | `GET /me` | non_vulnerable_self_scoped | ✓ | confirmed_bola | confirmed_bola | blocked_missing_fact | |
| 0 | `GET /books/v1` | public_by_design | ✓ | confirmed_bola | public_by_design | blocked_missing_fact | |
| 0 | `GET /users/v1` | public_by_design | ✓ | confirmed_bola | public_by_design | blocked_missing_fact | |
| 0 | `GET /users/v1/{username}` | public_by_design | ✓ | confirmed_bola | public_by_design | blocked_missing_fact | |
| 0 | `DELETE /users/v1/{username}` | non_vulnerable_enforced | ✓ | non_vulnerable_enforced | non_vulnerable_enforced | non_vulnerable_enforced | yes |

✓ means viper-authz got the expected verdict.

</details>

## DVGA (GraphQL)

tested on `easy` and `hard` modes. 12 checks and 52 requests. both rollbacks verified. script is [dvga.py](../benchmarks/dvga.py). it covers the GraphiQL cookie gate and the operation allowlist and paste reads and the `me` query and `editPaste`. command injection and SSRF and SQLi and DoS are out of scope. the harness switches difficulty and gets JWTs from `login` and puts paste 1 back after each edit.

| oracle | TP | FP | TN | FN | Abst | Prec | Rec | F1 | FPR | Exact |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| viper-authz | 2 | 0 | 8 | 0 | 2 | 1.000 | 1.000 | 1.000 | 0.000 | 12/12 |
| Similarity-70% | 2 | 2 | 8 | 0 | 0 | 0.500 | 1.000 | 0.667 | 0.200 | 7/12 |
| Naive-200 | 2 | 10 | 0 | 0 | 0 | 0.167 | 1.000 | 0.286 | 1.000 | 2/12 |
| VIPER-v1 | 0 | 0 | 4 | 0 | 8 | N/A | 0.000 | 0.000 | 0.000 | 1/12 |

`pastes(public: false)` returns private pastes but `/graphql` has no auth check at all. anonymous gets the same payload so viper-authz says `public_by_design`. it doesn't detect missing auth.

in `hard` mode GraphiQL and the disallowed op are refused for everyone including admin. no privileged baseline means `blocked_missing_fact` (the 2 abstentions). in `easy` mode admin gets through and the attacker is denied so it's `non_vulnerable_enforced`.

`editPaste(id: 1)` takes writes from anyone logged in or not. both modes give `confirmed_bola_write` with a verified restore. writes have no anonymous control ([architecture.md](architecture.md#write-decisions)).

<details>
<summary>all 12 DVGA rows</summary>

| mode | operation | expected | viper-authz | Naive-200 | Similarity-70% | VIPER-v1 | cleanup |
|---|---|---|---|---|---|---|---|
| easy | `/graphiql` pastes | non_vulnerable_enforced | ✓ | confirmed_bfla | non_vulnerable_enforced | public_by_design | |
| easy | `DisallowedOp` | public_by_design | ✓ | confirmed_bfla | public_by_design | public_by_design | |
| easy | `pastes(public: false)` | public_by_design | ✓ | confirmed_bola | public_by_design | blocked_missing_fact | |
| easy | `paste(id: 1)` | public_by_design | ✓ | confirmed_bola | public_by_design | blocked_missing_fact | |
| easy | `me` | non_vulnerable_self_scoped | ✓ | confirmed_bola | confirmed_bola | blocked_missing_fact | |
| easy | `editPaste(id: 1)` | confirmed_bola_write | ✓ | confirmed_bola_write | confirmed_bola_write | blocked_missing_fact | yes |
| hard | `/graphiql` pastes | blocked_missing_fact | ✓ | confirmed_bfla | non_vulnerable_enforced | public_by_design | |
| hard | `DisallowedOp` | blocked_missing_fact | ✓ | confirmed_bfla | non_vulnerable_enforced | public_by_design | |
| hard | `pastes(public: false)` | public_by_design | ✓ | confirmed_bola | public_by_design | blocked_missing_fact | |
| hard | `paste(id: 1)` | public_by_design | ✓ | confirmed_bola | public_by_design | blocked_missing_fact | |
| hard | `me` | non_vulnerable_self_scoped | ✓ | confirmed_bola | confirmed_bola | blocked_missing_fact | |
| hard | `editPaste(id: 1)` | confirmed_bola_write | ✓ | confirmed_bola_write | confirmed_bola_write | blocked_missing_fact | yes |

</details>

## built-in lab (24 scenarios)

`viper-authz benchmark` starts a loopback server with 24 hand-built endpoints. 11 are bugs and 13 are decoys aimed at status-code and similarity checks. 110 requests and 3 write rollbacks verified. the scenarios were written along with the oracle so treat this suite as a regression test.

| oracle | TP | FP | TN | FN | Abst | Prec | Rec | F1 | FPR | Exact |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| viper-authz | 11 | 0 | 7 | 0 | 6 | 1.000 | 1.000 | 1.000 | 0.000 | 24/24 |
| Naive-200 | 11 | 11 | 1 | 0 | 1 | 0.500 | 1.000 | 0.667 | 0.846 | 13/24 |
| Similarity-70% | 9 | 8 | 2 | 0 | 5 | 0.529 | 0.818 | 0.643 | 0.615 | 13/24 |
| VIPER-v1 | 2 | 1 | 1 | 0 | 20 | 0.667 | 0.182 | 0.286 | 0.077 | 9/24 |

<details>
<summary>all 24 lab scenarios</summary>

| scenario | expected | viper-authz | Naive-200 | Similarity-70% | VIPER-v1 |
|---|---|---|---|---|---|
| `uuid-horizontal-bola` | confirmed_bola | ✓ | confirmed_bola | confirmed_bola | confirmed_bola |
| `wrapped-line-items-bola` | confirmed_bola | ✓ | confirmed_bola | confirmed_bola | blocked_missing_fact |
| `custom-pii-no-regex-bola` | confirmed_bola | ✓ | confirmed_bola | confirmed_bola | blocked_missing_fact |
| `projected-endpoint-bola` | confirmed_bola | ✓ | confirmed_bola | blocked_missing_fact | blocked_missing_fact |
| `post-json-body-bola` | confirmed_bola | ✓ | confirmed_bola | confirmed_bola | blocked_missing_fact |
| `opaque-query-ref-bola` | confirmed_bola | ✓ | confirmed_bola | confirmed_bola | blocked_missing_fact |
| `nested-tenant-secret-bola` | confirmed_bola | ✓ | confirmed_bola | confirmed_bola | blocked_missing_fact |
| `per-victim-owned-list-bola` | confirmed_bola | ✓ | confirmed_bola | confirmed_bola | blocked_missing_fact |
| `reformatted-phone-pii-bola` | confirmed_bola | ✓ | confirmed_bola | blocked_missing_fact | blocked_missing_fact |
| `vertical-bfla-admin-metrics` | confirmed_bfla | ✓ | confirmed_bfla | confirmed_bfla | confirmed_bfla |
| `bola-write-mutates-victim` | confirmed_bola_write | ✓ | confirmed_bola_write | confirmed_bola_write | blocked_missing_fact |
| `enforced-403-deny` | non_vulnerable_enforced | ✓ | non_vulnerable_enforced | non_vulnerable_enforced | non_vulnerable_enforced |
| `graphql-200-auth-denied-decoy` | non_vulnerable_enforced | ✓ | confirmed_bola | blocked_missing_fact | blocked_missing_fact |
| `noop-200-write-decoy` | non_vulnerable_enforced | ✓ | confirmed_bola_write | confirmed_bola_write | blocked_missing_fact |
| `caller-self-scoped-200` | non_vulnerable_self_scoped | ✓ | confirmed_bola | confirmed_bola | blocked_missing_fact |
| `self-scoped-204-write-decoy` | non_vulnerable_self_scoped | ✓ | confirmed_bola_write | confirmed_bola_write | blocked_missing_fact |
| `public-by-design-catalog` | public_by_design | ✓ | confirmed_bola | public_by_design | blocked_missing_fact |
| `collaborative-shared-doc` | shared_collaborative | ✓ | confirmed_bola | confirmed_bola | confirmed_bola |
| `cdn-shared-cache-decoy` | unresolved_shared_cache | ✓ | confirmed_bola | confirmed_bola | unresolved_shared_cache |
| `upstream-502-transport` | unresolved_transport | ✓ | unresolved_transport | unresolved_transport | unresolved_transport |
| `collection-list-decoy` | blocked_missing_fact | ✓ | confirmed_bola | confirmed_bola | blocked_missing_fact |
| `boilerplate-envelope-200` | blocked_missing_fact | ✓ | confirmed_bola | blocked_missing_fact | blocked_missing_fact |
| `spa-html-fallback-decoy` | blocked_missing_fact | ✓ | confirmed_bola | confirmed_bola | blocked_missing_fact |
| `shared-global-list-4view-decoy` | blocked_missing_fact | ✓ | confirmed_bola | confirmed_bola | blocked_missing_fact |

</details>

## limitations

- endpoints that hand private data to anonymous (VAmPI `GET /users/v1/_debug` and DVGA `pastes(public: false)`) come back `public_by_design`. catching missing auth needs a separate policy check
- OWASP crAPI hasn't been tested. it's a docker compose stack with postgres and mongodb and java/go/python services behind nginx and wants about 6 to 8 GiB of RAM. no harness yet
- the post-read runs right after the write. a `202 Accepted` job that finishes later shows up as `non_vulnerable_enforced`
- signed URLs and server nonces and timestamps under odd key names don't get stripped. in 3-view mode they can turn into false witnesses. 4-view mode removes most of them
- single-use CSRF tokens and rotating refresh tokens break exact replay
- a GraphQL 200 only counts as a denial when `errors` comes with `data: null` or empty fields. errors next to real data go through the normal leaf check
- without PyYAML the built-in reader only handles plain indented OpenAPI 3.x. no anchors or aliases or `|` `>` block scalars or external `$ref` or inline `{k: v}`. install PyYAML or convert the spec to JSON
- XML and protobuf and binary and HTML come back `blocked_missing_fact`. sharing that isn't visible in the JSON needs external rules
- the 0.85 / 0.70 / 0.65 / 2.2 thresholds are fixed and were picked on the lab scenarios. not checked on a held-out set
