# viper-authz

checks REST and GraphQL APIs for broken object and function level authorization (BOLA / BFLA). pure python 3.11+ with no runtime dependencies.

it sends the same request as four callers: the owner, another user, an anonymous client and the other user on their own object. anything those responses share gets thrown out. a leak is only reported when the owner's data shows up in someone else's response. writes are checked with a canary value and rolled back after.

early beta (v0.4.0). tested on [OWASP VAmPI](https://github.com/erev0s/VAmPI), [DVGA](https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application), [Damn Vulnerable RESTaurant](https://github.com/theowni/Damn-Vulnerable-RESTaurant-API-Game) and [OWASP Juice Shop](https://github.com/juice-shop/juice-shop). MIT license.

![viper-authz architecture](docs/assets/architecture.png)

## install

```bash
pip install viper-authz
# or isolated CLI install:
pipx install viper-authz
```

from source:

```bash
git clone https://github.com/V1per0x7/viper-authz
cd viper-authz
pip install -e ".[dev]"
viper-authz benchmark   # runs the 24 built-in scenarios
```

## when to use something else

want an interactive burp plugin? use Autorize. need SQLi or XSS or fuzzing? use Nuclei or ZAP. viper-authz only checks whether user A can read or change user B's data.

it only reads JSON. HTML or XML or protobuf comes back as `blocked_missing_fact`. it also can't tell "public on purpose" from "forgot the auth check" so if anonymous gets the same data as the owner you get `public_by_design`. more in [limitations](docs/evaluation.md#limitations).

## usage

against a running server with the CLI (by default `ScopePolicy` only allows loopback and read-only methods):

```bash
viper-authz check \
  --url http://127.0.0.1:8080/api/orders/ord_alice_1 \
  --peer-url http://127.0.0.1:8080/api/orders/ord_bob_2 \
  --victim-auth "Bearer ALICE_JWT" \
  --attacker-auth "Bearer BOB_JWT" \
  --fail-on-finding

viper-authz verify-live scenario.yml --format sarif --fail-on-finding
```

offline from a spec or a HAR file or a recorded bundle:

```bash
viper-authz graph-from-openapi openapi3.yml
viper-authz graph-from-har --synthesize-edges trace.har
viper-authz verify-bundle bundle.json
```

or from python:

```python
from viper_authz import (
    ActorRole, AuthorizationAxis, AuthzVerifier, ExactReplayRequest,
    InsertionLocusV1, LiveScenarioSpec, ScopePolicy, SubjectContext,
)

victim = SubjectContext(ActorRole.VICTIM, "subj_alice", principal_ids=("alice",), token="ALICE_JWT")
attacker = SubjectContext(ActorRole.ATTACKER, "subj_bob", principal_ids=("bob",), token="BOB_JWT")
anon = SubjectContext(ActorRole.ANONYMOUS, "subj_anon")

spec = LiveScenarioSpec(
    case_id="order-read",
    axis=AuthorizationAxis.HORIZONTAL,
    victim_ctx=victim,
    attacker_ctx=attacker,
    anon_ctx=anon,
    producer_request=ExactReplayRequest("POST", "http://127.0.0.1:8080/api/orders", body="{}"),
    consumer_request=ExactReplayRequest("GET", "http://127.0.0.1:8080/api/orders/ord_0001"),
    target_locus=InsertionLocusV1("path", (2,), value_kind="opaque_id"),
)
scope = ScopePolicy(allowed_hosts=("127.0.0.1",), allow_state_changing_methods=True)
finding, _records = AuthzVerifier().verify_live_scenario(spec, scope=scope)
print(finding.verdict.value, finding.proof_tier.value)
# confirmed_bola tier4_causal_4view
```

## benchmarks

91 checks over six suites. compared with "any 2xx is a bug" (Naive-200), 70% body similarity (Similarity-70%) and the regex heuristic this project started as (VIPER-v1).

![benchmark results](docs/assets/benchmarks.png)

the four real targets account for 13 vulnerable rows from 12 bugs including 3 BFLA cases. `fp_stress.py` hits 0.000 FPR on 12 decoys. every row is in [docs/evaluation.md](docs/evaluation.md) and the scripts are in [benchmarks/](benchmarks/).

## docs

check [docs/](docs/) for the writeups and figures: [architecture](docs/architecture.md) covers the read/write model and decision gates and verdict lattice, and [evaluation](docs/evaluation.md) has every benchmark table and the limitations.

## repo layout

```text
src/viper_authz/   the package
tests/             pytest + hypothesis
benchmarks/        vampi.py dvga.py dv_restaurant.py juice_shop.py fp_stress.py
docs/              architecture.md, evaluation.md, images
scripts/           make_figures.py (redraws docs/assets)
```

```bash
pytest -v
mypy --strict src/viper_authz benchmarks
ruff check src tests benchmarks
```

only test APIs you own or have written permission to test.
