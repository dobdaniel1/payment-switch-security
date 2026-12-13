# payment-switch-security

[![security](https://github.com/dobdaniel1/payment-switch-security/actions/workflows/ci.yml/badge.svg)](https://github.com/dobdaniel1/payment-switch-security/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.11%2B-blue)
![schemathesis](https://img.shields.io/badge/Schemathesis-4-2c7fb8)
![zap](https://img.shields.io/badge/OWASP%20ZAP-API%20scan-6f42c1)

Security tests for a card payment switch, in Python with pytest, Schemathesis and OWASP ZAP.

The system under test is [payment-switch-simulator](https://github.com/dobdaniel1/payment-switch-simulator). The tests check who may call what, that one terminal cannot touch another's transactions, that card data never shows up in responses, errors, logs or the database, and that hostile input gets a clean refusal instead of a crash.

## What it checks

| Area | Tests | How | Reference |
|---|---|---|---|
| Authentication | 12 | Every operation in the live OpenAPI document is called without a key, with wrong keys and with a terminal key on operator endpoints. Rotated and removed keys stop working. Keys are long, unique and never shown twice | OWASP API2, API5 |
| Terminal isolation | 9 | Two provisioned terminals. One tries to read, list, reverse by id, void, reverse by STAN, pre-record a reversal for, charge as, and replay the other's purchase | OWASP API1, PCI DSS 7.2 |
| Card data | 15 | A fresh Luhn-valid PAN per test (13, 16 and 19 digits) is searched for in every response, validation and parse errors, the settlement file, the container logs and a full `pg_dump`. CVV fields must not be echoed, logged or stored, and no unkeyed SHA-256 of the PAN may be stored | PCI DSS 3.3.1, 3.4.1, 3.5.1 |
| HTTP hardening | 17 | Security headers on API and console, no CORS for foreign origins, 2 MB bodies, SQL and path probes, NUL bytes, mass assignment of `status` or `response_code`, amounts that are not whole minor units, internals in error bodies | OWASP API3, API4, API8 |
| Fuzzing | 2 | Schemathesis generates valid and invalid requests from the OpenAPI document, as the operator and as a terminal. No 500s; every answer must match its documented schema | PCI DSS 6.2.4 |
| ZAP scan | 2 | OWASP ZAP API scan from the OpenAPI document, authenticated as the operator. Medium and High alerts fail the build unless accepted with a reason | OWASP API8 |

Every search for something that must not be there is paired with one that must match. The log search must find a marker request made seconds earlier, and the database search must find the purchase's RRN. A search that can never find anything cannot pass by accident.

## What the first run found

Against switch `61d780e`, before any fix: 28 of 52 checks failed, the fuzzer failed 2 of 15 operations (a 500 and an undocumented error shape), and ZAP reported the same kind of 500.

| Finding | Severity | Fix in the switch |
|---|---|---|
| No authentication. Anyone could take hosts down, close batches, wipe data or reverse any purchase | Critical | Bearer keys on every `/v1` call. Terminal keys are issued by the operator, shown once and stored hashed |
| No terminal isolation. A terminal could reverse another's purchase by guessing its STAN, or record a reversal in advance that cancels the purchase the moment it is approved | Critical | A terminal key covers one terminal and one merchant: 404 for another terminal's transactions, 403 for acting as it |
| Validation errors echoed the request. A PAN with spaces, a PAN too long or a missing field returned the full card number in the 422 body | High | Errors name the field and drop the value |
| Server errors from input. A NUL byte in a path or query reached PostgreSQL, and a huge `offset` overflowed it | Medium | NUL refused with 400 before routing; `offset` bounded |
| No request size limit. 2 MB bodies were accepted | Medium | 413 over 1 MiB, chunked or not |
| A CSV host file with a bare carriage return crashed reconciliation. Found by the fuzzer after the first fixes | Medium | CSV errors become 422 |
| Missing headers: no `nosniff`, no CSP or framing protection on the console, server banner sent | Low | Headers on every response; console scripts and styles moved to files so the CSP needs no `unsafe-inline` |
| `true` accepted as an amount of 1 | Low | Amount must be a JSON integer |
| 422 from reconciliation did not match the documented error schema | Low | Same shape as validation errors |

**Root cause.** The switch was built as a target for functional, performance and fault testing, and access control was never in its requirements. No requirement meant no test, and no test meant nobody saw the gaps. The card numbers in 422 responses had a separate cause: the switch masked PANs everywhere it built a response itself, but validation errors come from a framework default that echoes the submitted value, and nobody had checked it.

Already correct on the first run: PAN masking (first six, last four), no PAN or CVV in logs or the database, the keyed PAN hash, a masked settlement file, no CORS, client-set outcome fields ignored, SQL probes handled.

After the fixes: 55 of 55 pass, fuzzing finds nothing at 60 examples per operation (300 on random seeds), and ZAP reports no unaccepted Medium or High alerts. The API and UI ([qa-automation-framework](https://github.com/dobdaniel1/qa-automation-framework)), [performance](https://github.com/dobdaniel1/payment-switch-perf), [model-based](https://github.com/dobdaniel1/payment-switch-mbt) and [chaos](https://github.com/dobdaniel1/payment-switch-chaos) suites pass against the secured switch.

### Accepted ZAP alerts

| Alert | Why accepted |
|---|---|
| 10062 PII Disclosure (High) | The OpenAPI example card is 4111111111111111, the public Visa test number, so integrators can try the API. No real PAN is ever returned |

## Not covered

- **TLS and HSTS.** They belong to the proxy in front of the switch, which this setup does not have.
- **Rate limiting and key guessing.** Keys are 256-bit random values, so guessing is not practical; limiting request rates belongs at the gateway.
- **Business rules such as refunds without a matching purchase.** These need a fraud and risk policy, not a security control.
- **Card cryptography (PIN blocks, EMV cryptograms).** The simulator does not process them.
- **Dependency and container image scanning.**

## Run it

Start the switch from its repo, then run the tests from this one:

```bash
cd ../payment-switch-simulator && docker compose -p switchsim up -d --build --wait
cd ../payment-switch-security
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
pytest              # everything except ZAP, about 30 s
pytest -m zap       # OWASP ZAP API scan in Docker, about a minute; report in reports/zap/
```

The log and database checks read the `switchsim` containers through `docker`.

| Setting | Default |
|---|---|
| `SWITCH_URL` | `http://localhost:8000` |
| `SWITCH_OPERATOR_KEY` | `local-operator-key` (set by the switch's docker-compose) |
| `SWITCH_API_CONTAINER`, `SWITCH_DB_CONTAINER` | `switchsim-api-1`, `switchsim-db-1` |
| `FUZZ_EXAMPLES` | `60` per operation |
| `FUZZ_RANDOM` | unset: fixed seed, so a red build reruns the same way. `1`: new seed each run |

CI starts the switch from its main branch, runs everything and keeps the ZAP report as an artifact. A nightly run at 05:00 UTC fuzzes with a new seed and 300 examples per operation.

All card numbers are public test numbers or generated at run time; none are stored in this repo.

## License

MIT
