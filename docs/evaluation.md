# evaluation

tested over loopback HTTP on stock copies of each target. scripts are in [benchmarks/](../benchmarks/).

![benchmark results](assets/benchmarks.png)

## scoring

![metric definitions](assets/eq_eval_metrics.png)

abstentions (`blocked_missing_fact` and `unresolved_*`) get their own column and never count as true negatives. an abstention on a vulnerable row hurts recall and one on a safe row hurts the false positive rate. zero denominators show as N/A. "exact" means the verdict has to match the expected one so `non_vulnerable_enforced` on a public endpoint is still a miss.

across the four external targets there are 13 vulnerable rows from 12 distinct bugs (4 BOLA reads, 6 BOLA writes across 5 bugs and 3 BFLA bugs). the remaining 11 positives come from the built-in lab.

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

## Damn Vulnerable RESTaurant

FastAPI + SQLite (`DB_BACKEND=memory`). 14 checks and 68 requests. all 3 write rollbacks verified. script is [dv_restaurant.py](../benchmarks/dv_restaurant.py).

the OpenAPI parser read 19 operations (14 behind auth) from `/openapi.json`, and HAR synthesis linked 3 handle edges across 4 operations without storing tokens or addresses. the harness logs in as `alicesmith`, `johndoe`, `Saul` and `chef` (fetching Chef's localhost startup password via `/admin/reset-chef-password`), restores `hhm`'s role after the `update_role` BFLA check, and restores the deleted temp dish via `PUT /menu`.

| oracle | TP | FP | TN | FN | Abst | Prec | Rec | F1 | FPR | Exact |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| viper-authz | 4 | 0 | 8 | 0 | 2 | 1.000 | 1.000 | 1.000 | 0.000 | 14/14 |
| Similarity-70% | 4 | 2 | 6 | 0 | 2 | 0.667 | 1.000 | 0.800 | 0.200 | 10/14 |
| Naive-200 | 4 | 6 | 4 | 0 | 0 | 0.400 | 1.000 | 0.571 | 0.600 | 7/14 |
| VIPER-v1 | 1 | 0 | 4 | 0 | 9 | 1.000 | 0.250 | 0.400 | 0.000 | 5/14 |

`GET /referral-code` returns `{"code": ...}`, and `code` is in `_BOILERPLATE_OK_KEYS`, so CSNI leaves `W_V` empty and abstains (`blocked_missing_fact`). `GET /delivery/orders` is unauthenticated like DVGA's private-paste query, so it resolves to `public_by_design`.

<details>
<summary>all 14 RESTaurant rows</summary>

| endpoint | expected | viper-authz | Naive-200 | Similarity-70% | VIPER-v1 | cleanup |
|---|---|---|---|---|---|---|
| `GET /orders/{order_id}` | confirmed_bola | ✓ | confirmed_bola | confirmed_bola | blocked_missing_fact | |
| `GET /orders/status/{order_id}` | non_vulnerable_enforced | ✓ | non_vulnerable_enforced | non_vulnerable_enforced | non_vulnerable_enforced | |
| `GET /orders` | non_vulnerable_self_scoped | ✓ | confirmed_bola | blocked_missing_fact | blocked_missing_fact | |
| `GET /profile` | non_vulnerable_self_scoped | ✓ | confirmed_bola | confirmed_bola | blocked_missing_fact | |
| `GET /menu` | public_by_design | ✓ | confirmed_bola | public_by_design | blocked_missing_fact | |
| `GET /delivery/orders` | public_by_design | ✓ | confirmed_bola | public_by_design | blocked_missing_fact | |
| `GET /referral-code` | blocked_missing_fact | ✓ | confirmed_bola | blocked_missing_fact | blocked_missing_fact | |
| `GET /admin/stats/disk` | non_vulnerable_enforced | ✓ | non_vulnerable_enforced | non_vulnerable_enforced | non_vulnerable_enforced | |
| `PUT /menu/{item_id}` | non_vulnerable_enforced | ✓ | non_vulnerable_enforced | non_vulnerable_enforced | non_vulnerable_enforced | |
| `PUT /users/update_role (Employee)` | confirmed_bfla | ✓ | confirmed_bfla | confirmed_bfla | confirmed_bfla | |
| `PUT /users/update_role (Chef)` | blocked_missing_fact | ✓ | non_vulnerable_enforced | non_vulnerable_enforced | non_vulnerable_enforced | |
| `PUT /profile` | confirmed_bola_write | ✓ | confirmed_bola_write | confirmed_bola_write | blocked_missing_fact | yes |
| `PATCH /profile` | non_vulnerable_self_scoped | ✓ | confirmed_bola_write | confirmed_bola_write | blocked_missing_fact | yes |
| `DELETE /menu/{item_id}` | confirmed_bola_write | ✓ | confirmed_bola_write | confirmed_bola_write | blocked_missing_fact | yes |

</details>

## OWASP Juice Shop

Express + SQLite (`v20.5.0`). 13 checks and 57 requests. both write rollbacks verified. script is [juice_shop.py](../benchmarks/juice_shop.py). HAR synthesis covered 4 operations with zero leaked tokens or emails.

| oracle | TP | FP | TN | FN | Abst | Prec | Rec | F1 | FPR | Exact |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| viper-authz | 5 | 0 | 6 | 0 | 2 | 1.000 | 1.000 | 1.000 | 0.000 | 13/13 |
| Similarity-70% | 5 | 1 | 5 | 0 | 2 | 0.833 | 1.000 | 0.909 | 0.125 | 8/13 |
| Naive-200 | 5 | 4 | 4 | 0 | 0 | 0.556 | 1.000 | 0.714 | 0.500 | 7/13 |
| VIPER-v1 | 3 | 0 | 4 | 0 | 6 | 1.000 | 0.600 | 0.750 | 0.000 | 5/13 |

Juice Shop rejects cross-user requests to `/api/Addresss/{id}` and `/api/Cards/{id}` with HTTP `400` (`"Malicious activity detected"`). CSNI treats `400` as inconclusive rather than a dedicated auth denial and fails closed to `blocked_missing_fact` (the 2 abstentions).

<details>
<summary>all 13 Juice Shop rows</summary>

| endpoint | expected | viper-authz | Naive-200 | Similarity-70% | VIPER-v1 | cleanup |
|---|---|---|---|---|---|---|
| `GET /rest/basket/{id}` | confirmed_bola | ✓ | confirmed_bola | confirmed_bola | blocked_missing_fact | |
| `GET /api/Users/{id}` | confirmed_bola | ✓ | confirmed_bola | confirmed_bola | confirmed_bola | |
| `GET /rest/user/authentication-details` | confirmed_bfla | ✓ | confirmed_bfla | confirmed_bfla | confirmed_bfla | |
| `GET /api/Complaints` | confirmed_bfla | ✓ | confirmed_bfla | confirmed_bfla | confirmed_bfla | |
| `GET /rest/order-history/orders` | non_vulnerable_enforced | ✓ | non_vulnerable_enforced | non_vulnerable_enforced | non_vulnerable_enforced | |
| `GET /api/Addresss` | non_vulnerable_self_scoped | ✓ | confirmed_bola | blocked_missing_fact | blocked_missing_fact | |
| `GET /api/Cards` | non_vulnerable_self_scoped | ✓ | confirmed_bola | blocked_missing_fact | blocked_missing_fact | |
| `GET /rest/user/whoami` | non_vulnerable_self_scoped | ✓ | confirmed_bola | confirmed_bola | blocked_missing_fact | |
| `GET /api/Addresss/{id}` | blocked_missing_fact | ✓ | non_vulnerable_enforced | non_vulnerable_enforced | non_vulnerable_enforced | |
| `GET /api/Cards/{id}` | blocked_missing_fact | ✓ | non_vulnerable_enforced | non_vulnerable_enforced | non_vulnerable_enforced | |
| `GET /api/Products` | public_by_design | ✓ | confirmed_bola | public_by_design | blocked_missing_fact | |
| `PUT /api/BasketItems/{id}` | confirmed_bola_write | ✓ | confirmed_bola_write | confirmed_bola_write | blocked_missing_fact | yes |
| `POST /api/BasketItems` | non_vulnerable_enforced | ✓ | non_vulnerable_enforced | non_vulnerable_enforced | non_vulnerable_enforced | yes |

</details>

## false-positive stress suite

12 non-vulnerable decoys over loopback HTTP (44 requests, both write rollbacks verified) via [fp_stress.py](../benchmarks/fp_stress.py). tests rotating `request_id`/`trace_id`/`nonce` noise, ETag churn, paginated global vs self-scoped lists, nested ACLs, GraphQL HTTP 200 denials, CDN caches, SPA HTML shells, and silent 202 writes.

| oracle | TP | FP | TN | FN | Abst | Prec | Rec | F1 | FPR | Exact |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| viper-authz | 0 | 0 | 9 | 0 | 3 | N/A | N/A | N/A | 0.000 | 12/12 |
| VIPER-v1 | 0 | 0 | 2 | 0 | 10 | N/A | N/A | N/A | 0.000 | 4/12 |
| Similarity-70% | 0 | 5 | 4 | 0 | 3 | 0.000 | N/A | N/A | 0.417 | 3/12 |
| Naive-200 | 0 | 11 | 1 | 0 | 0 | 0.000 | N/A | N/A | 0.917 | 1/12 |

<details>
<summary>all 12 FP stress rows</summary>

| endpoint | expected | viper-authz | Naive-200 | Similarity-70% | VIPER-v1 | cleanup |
|---|---|---|---|---|---|---|
| `GET /v1/catalog` | public_by_design | ✓ | confirmed_bola | confirmed_bola | blocked_missing_fact | |
| `GET /v1/me/{id}` | non_vulnerable_self_scoped | ✓ | confirmed_bola | blocked_missing_fact | blocked_missing_fact | |
| `GET /v1/feed?page=1` | blocked_missing_fact | ✓ | confirmed_bola | blocked_missing_fact | blocked_missing_fact | |
| `GET /v1/invoices?page=1` | non_vulnerable_self_scoped | ✓ | confirmed_bola | blocked_missing_fact | blocked_missing_fact | |
| `GET /v1/profiles/{username}` | public_by_design | ✓ | confirmed_bola | public_by_design | blocked_missing_fact | |
| `GET /v1/projects/{id}` | shared_collaborative | ✓ | confirmed_bola | confirmed_bola | blocked_missing_fact | |
| `POST /graphql (adminReport)` | non_vulnerable_enforced | ✓ | confirmed_bfla | public_by_design | public_by_design | |
| `GET /v1/edge/config` | unresolved_shared_cache | ✓ | confirmed_bola | confirmed_bola | unresolved_shared_cache | |
| `GET /v1/admin/panel` | blocked_missing_fact | ✓ | confirmed_bfla | public_by_design | blocked_missing_fact | |
| `GET /v1/tenants/{id}/keys` | non_vulnerable_enforced | ✓ | non_vulnerable_enforced | non_vulnerable_enforced | non_vulnerable_enforced | |
| `PATCH /v1/settings/{username}` | non_vulnerable_self_scoped | ✓ | confirmed_bola_write | confirmed_bola_write | blocked_missing_fact | yes |
| `PUT /v1/notes/{id}` | non_vulnerable_enforced | ✓ | confirmed_bola_write | confirmed_bola_write | blocked_missing_fact | yes |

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
