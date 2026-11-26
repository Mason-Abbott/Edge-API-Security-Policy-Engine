# Edge API Security Policy Engine

The Edge API Security Policy Engine evaluates incoming API requests against a fail-closed, three-stage security pipeline before forwarding traffic downstream. It enforces per-IP token-bucket rate limiting (`429 RATE_LIMIT`), token authentication and Broken Object Level Authorization (BOLA) ownership checks (`401 UNAUTHENTICATED`, `403 UNKNOWN_ROUTE`, `403 BOLA_FORBIDDEN`), and positive-allowlist request schema validation (`400 SCHEMA_INVALID`) for `GET` and `POST /orders/<owner>` requests, allowing valid traffic (`200 OK`) and rejecting invalid or unauthorized requests by default.

## What I Built vs. Provided Scaffold
I implemented `EdgePolicy.java` (`allowRateLimit`, `checkAuthAndBola`, `validateSchema`, and `evaluate`), including per-IP token buckets, fail-closed authentication and BOLA checks, and positive-allowlist validation. `Main.java` (trace parser, token/bucket setup, and result formatter), `Makefile`, and the trace suite in `test_tr/` (`clean.trace`, `ratelimit.trace`, `bola.trace`, `schema.trace`, and `mixed.trace`) were provided as part of the coursework scaffold; `EdgePolicy.java` is the single-file submission.

## Build & Run
From a fresh clone in the repository root:

~~~text
make
make test
~~~

To run a single trace or remove generated `.class` files:

~~~text
java Main test_tr/clean.trace
make clean
~~~

## Sample Output / Verification
Compiled cleanly with `javac -Xlint:all -Werror` and verified across all five traces in `test_tr/`:

~~~text
javac -Xlint:all -Werror Main.java EdgePolicy.java
java Main test_tr/clean.trace
ALLOW req=0 ip=10.0.0.1 user=alice method=GET path=/users/alice/profile status=200
ALLOW req=1 ip=10.0.0.1 user=alice method=POST path=/orders/alice status=200
ALLOW req=2 ip=10.0.0.2 user=bob method=GET path=/users/bob/profile status=200
ALLOW req=3 ip=10.0.0.3 user=admin method=GET path=/users/bob/profile status=200
ALLOW req=4 ip=10.0.0.1 user=alice method=POST path=/orders/alice status=200
STATS total=5 allowed=5 denied=0 rate_limited=0 auth_denied=0 schema_denied=0
java Main test_tr/mixed.trace
DENY req=0 ip=10.0.0.9 method=GET path=/users/bob/profile status=403 reason=BOLA_FORBIDDEN
DENY req=1 ip=10.0.0.9 method=POST path=/orders/alice status=400 reason=SCHEMA_INVALID
DENY req=2 ip=10.0.0.9 method=GET path=/users/alice/profile status=429 reason=RATE_LIMIT
ALLOW req=3 ip=10.0.0.2 user=bob method=POST path=/orders/bob status=200
STATS total=4 allowed=1 denied=3 rate_limited=1 auth_denied=1 schema_denied=1
~~~
