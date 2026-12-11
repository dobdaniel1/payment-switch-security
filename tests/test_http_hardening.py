"""Headers, request limits and hostile input. TLS and HSTS belong to the proxy in front of the
switch and are out of scope here."""

import pytest

SQL_AND_PATH_PROBES = [
    "' OR '1'='1",
    "1; DROP TABLE transactions; --",
    "../../etc/passwd",
    "%00",
    "<script>alert(1)</script>",
]


def test_check_that_api_responses_carry_nosniff_no_store_and_no_server_banner(operator):
    r = operator.get("/v1/hosts")
    assert r.headers.get("x-content-type-options") == "nosniff"
    assert r.headers.get("cache-control") == "no-store"
    assert "uvicorn" not in r.headers.get("server", "").lower()


def test_check_that_the_console_cannot_be_framed_and_limits_scripts(anonymous):
    r = anonymous.get("/")
    assert r.status_code == 200
    csp = r.headers.get("content-security-policy", "")
    assert "frame-ancestors 'none'" in csp
    assert "default-src 'self'" in csp
    assert r.headers.get("x-frame-options") == "DENY"
    assert r.headers.get("referrer-policy") == "no-referrer"


def test_check_that_cross_origin_requests_are_not_allowed(operator):
    r = operator.options(
        "/v1/transactions",
        headers={"Origin": "https://attacker.example", "Access-Control-Request-Method": "POST"},
    )
    assert "access-control-allow-origin" not in r.headers
    r = operator.get("/v1/hosts", headers={"Origin": "https://attacker.example"})
    assert "access-control-allow-origin" not in r.headers


def test_check_that_a_2_mb_body_is_refused_with_413(terminal):
    big = terminal.body(note="x" * 2_000_000)
    r = terminal.http.post("/v1/transactions", json=big)
    assert r.status_code == 413


@pytest.mark.parametrize("probe", SQL_AND_PATH_PROBES)
def test_check_that_sql_path_and_script_probes_get_a_4xx_not_a_500(operator, probe):
    by_id = operator.get(f"/v1/transactions/{probe}")
    assert by_id.status_code in (400, 404, 422), by_id.text
    listed = operator.get("/v1/transactions", params={"status": probe})
    assert listed.status_code in (200, 400, 422), listed.text
    if listed.status_code == 200:
        assert listed.json() == []


def test_check_that_a_client_cannot_set_the_status_code_or_ids_of_a_transaction(terminal):
    # Amounts ending in 51 are declined by the simulated issuer.
    r = terminal.purchase(
        amount=10_051,
        status="APPROVED",
        response_code="00",
        auth_code="123456",
        host_id="host-c",
        id="00000000-0000-0000-0000-000000000001",
        rrn="000000000001",
    )
    assert r.status_code == 201
    txn = r.json()
    assert (txn["status"], txn["response_code"], txn["auth_code"]) == ("DECLINED", "51", None)
    assert txn["id"] != "00000000-0000-0000-0000-000000000001"
    assert txn["rrn"] != "000000000001"


@pytest.mark.parametrize("amount", [0, -100, 10.5, 10_000_000_000, "1e3", True])
def test_check_that_an_amount_must_be_a_positive_whole_number_of_minor_units(terminal, amount):
    assert terminal.purchase(amount=amount).status_code == 422


def test_check_that_error_responses_hide_tracebacks_and_internals(operator):
    r = operator.post(
        "/v1/settlement/batches/00000000-0000-0000-0000-000000000000/reconcile",
        content="rrn,amount\n1,2\n",
        headers={"Content-Type": "text/csv"},
    )
    assert r.status_code == 404
    for leak in ("Traceback", "sqlalchemy", "psycopg", "/srv/app"):
        assert leak not in r.text
