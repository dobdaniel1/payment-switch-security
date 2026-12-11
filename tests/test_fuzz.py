"""Schemathesis generates valid and invalid requests from the switch's own OpenAPI document.
No request may cause a 500, and every answer must match the documented schema.

Push builds use a fixed seed so a red build can be rerun as is. Set FUZZ_RANDOM=1 for a new
seed each run (the nightly job does), and FUZZ_EXAMPLES for a longer run."""

import os

import pytest
import schemathesis
from hypothesis import HealthCheck, settings
from schemathesis.checks import not_a_server_error
from schemathesis.specs.openapi.checks import response_schema_conformance
from support import BASE_URL, OPERATOR_KEY, TERMINAL_OPERATIONS, Terminal, bearer, random_id

FUZZ = settings(
    max_examples=int(os.getenv("FUZZ_EXAMPLES", "60")),
    derandomize=os.getenv("FUZZ_RANDOM") != "1",
    deadline=None,
    suppress_health_check=list(HealthCheck),
)
CHECKS = [not_a_server_error, response_schema_conformance]


@pytest.fixture(scope="session")
def api_schema():
    return schemathesis.openapi.from_url(f"{BASE_URL}/openapi.json")


@pytest.fixture(scope="module", autouse=True)
def hosts_back_up(operator):
    yield
    for host in operator.get("/v1/hosts").json():
        operator.patch(f"/v1/hosts/{host['id']}", json={"status": "up"})


@pytest.fixture(scope="module")
def fuzz_terminal(operator):
    terminal_id, merchant_id = random_id("FUZ", 8), random_id("FUZMERCHANT", 15)
    r = operator.put(f"/v1/terminals/{terminal_id}", json={"merchant_id": merchant_id})
    yield Terminal(terminal_id, merchant_id, r.raise_for_status().json()["api_key"])
    operator.delete(f"/v1/terminals/{terminal_id}")


schema = schemathesis.pytest.from_fixture("api_schema")


# Reset wipes every other suite's data, so it is not fuzzed.
@schema.exclude(path="/v1/admin/reset").parametrize()
@FUZZ
def test_check_that_generated_operator_requests_never_cause_a_500_or_break_the_schema(case):
    case.call_and_validate(headers=bearer(OPERATOR_KEY), checks=CHECKS)


@schema.include(
    name=[f"{method} {path}" for method, path in sorted(TERMINAL_OPERATIONS)]
).parametrize()
@FUZZ
def test_check_that_generated_terminal_requests_never_cause_a_500_or_break_the_schema(
    case, fuzz_terminal
):
    # Keep the generated request inside the terminal's own scope, so it reaches the real logic
    # instead of stopping at 403.
    if isinstance(case.body, dict):
        if "terminal_id" in case.body:
            case.body["terminal_id"] = fuzz_terminal.terminal_id
        if "merchant_id" in case.body:
            case.body["merchant_id"] = fuzz_terminal.merchant_id
    case.call_and_validate(headers=bearer(fuzz_terminal.key), checks=CHECKS)
