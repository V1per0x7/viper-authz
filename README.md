# viper-authz

checks REST and GraphQL APIs for broken object and function level authorization (BOLA / BFLA). pure python 3.11+ with no runtime dependencies.

it sends the same request as four callers: the owner, another user, an anonymous client and the other user on their own object. anything those responses share gets thrown out. a leak is only reported when the owner's data shows up in someone else's response. writes are checked with a canary value and rolled back after.

early beta (v0.4.0). tested on [OWASP VAmPI](https://github.com/erev0s/VAmPI), [DVGA](https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application), [Damn Vulnerable RESTaurant](https://github.com/theowni/Damn-Vulnerable-RESTaurant-API-Game) and [OWASP Juice Shop](https://github.com/juice-shop/juice-shop). MIT license.

![viper-authz architecture](docs/assets/architecture.png)

## install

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

offline from a spec or a HAR file or a recorded bundle:

```bash
viper-authz graph-from-openapi openapi3.yml
viper-authz graph-from-har --synthesize-edges trace.har
viper-authz verify-bundle bundle.json --format sarif
```

live against a running server from the CLI (`check` for one route or `verify-live` with a YAML/JSON scenario file supporting `login` requests and custom headers):

```bash
viper-authz check \
  --url http://127.0.0.1:8080/api/orders/ord_0001 \
  --peer-url http://127.0.0.1:8080/api/orders/ord_0002 \
  --victim-auth "Bearer ALICE_JWT" \
  --attacker-auth "Bearer BOB_JWT" \
  --victim-header "X-Tenant-ID: t1"

viper-authz verify-live scenario.yml --format sarif -o results.sarif --fail-on-finding
```

confirmed leaks list the exact JSON path and a masked value preview (`$.data.order.shipping_address: "30***04"`).

## benchmarks

91 checks over six suites. compared with "any 2xx is a bug" (Naive-200), 70% body similarity (Similarity-70%) and the regex heuristic this project started as (VIPER-v1).

![benchmark results](docs/assets/benchmarks.png)

the four real targets account for 13 vulnerable rows from 12 bugs, including 3 external BFLA cases. `fp_stress.py` hits 0.000 FPR across 12 non-vulnerable decoys. every row is in [docs/evaluation.md](docs/evaluation.md) and the scripts are in [benchmarks/](benchmarks/).

## repo layout

```text
src/viper_authz/   the package
tests/             pytest + hypothesis
benchmarks/        vampi.py, dvga.py, dv_restaurant.py, juice_shop.py, fp_stress.py
docs/              architecture.md, evaluation.md, images
scripts/           make_figures.py (redraws docs/assets)
```

```bash
pytest -v
mypy --strict src/viper_authz benchmarks
ruff check src tests benchmarks
```

only test APIs you own or have written permission to test.
