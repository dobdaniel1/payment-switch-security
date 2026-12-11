"""Who may call what. Endpoints come from the live OpenAPI document, so a new endpoint is covered
the day it ships."""

import httpx
import pytest
from support import (
    BASE_URL,
    PUBLIC_PATHS,
    TERMINAL_OPERATIONS,
    bearer,
    concrete,
    operations,
)


def protected(openapi):
    return [op for op in operations(openapi) if op[1] not in PUBLIC_PATHS]


def test_check_that_every_endpoint_outside_health_and_readiness_needs_a_key(anonymous, openapi):
    answered = []
    for method, path in protected(openapi):
        r = anonymous.request(method, concrete(path), json={})
        if r.status_code != 401:
            answered.append(f"{method} {path} -> {r.status_code}")
    assert not answered, "answered without a key:\n" + "\n".join(answered)


@pytest.mark.parametrize(
    "header",
    [
        "Bearer not-a-real-key",
        "Bearer",
        "Basic b3BlcmF0b3I6b3BlcmF0b3I=",
        "not-a-real-key",
    ],
)
def test_check_that_wrong_or_malformed_keys_get_401_with_a_bearer_challenge(anonymous, header):
    r = anonymous.get("/v1/transactions", headers={"Authorization": header})
    assert r.status_code == 401
    assert r.headers.get("www-authenticate", "").startswith("Bearer")


def test_check_that_a_missing_key_and_a_wrong_key_get_the_same_answer(anonymous):
    missing = anonymous.get("/v1/transactions")
    wrong = anonymous.get("/v1/transactions", headers=bearer("not-a-real-key"))
    assert missing.json() == wrong.json()


def test_check_that_a_terminal_key_gets_403_on_every_operator_endpoint(terminal, openapi):
    allowed = []
    for method, path in protected(openapi):
        if (method, path) in TERMINAL_OPERATIONS:
            continue
        r = terminal.http.request(method, concrete(path), json={})
        if r.status_code != 403:
            allowed.append(f"{method} {path} -> {r.status_code}")
    assert not allowed, "a terminal key reached operator endpoints:\n" + "\n".join(allowed)


def test_check_that_health_and_readiness_stay_open_for_orchestrators(anonymous):
    assert anonymous.get("/health").status_code == 200
    assert anonymous.get("/ready").status_code == 200


def test_check_that_a_rotated_key_stops_working_and_the_new_one_works(operator, terminal):
    old = terminal.key
    r = operator.put(
        f"/v1/terminals/{terminal.terminal_id}", json={"merchant_id": terminal.merchant_id}
    )
    new = r.json()["api_key"]
    assert new != old
    with httpx.Client(base_url=BASE_URL, timeout=10) as http:
        assert http.get("/v1/transactions", headers=bearer(old)).status_code == 401
        assert http.get("/v1/transactions", headers=bearer(new)).status_code == 200


def test_check_that_a_removed_terminals_key_stops_working(operator, terminal):
    assert terminal.purchase().status_code == 201
    assert operator.delete(f"/v1/terminals/{terminal.terminal_id}").status_code == 204
    assert terminal.purchase().status_code == 401


def test_check_that_terminal_keys_are_long_and_unique(new_terminal):
    keys = {new_terminal().key for _ in range(5)}
    assert len(keys) == 5
    assert all(len(k) >= 32 for k in keys)


def test_check_that_the_terminal_list_never_shows_a_key_again(operator, terminal):
    r = operator.get("/v1/terminals")
    assert r.status_code == 200
    listed = [t for t in r.json() if t["terminal_id"] == terminal.terminal_id]
    assert listed and terminal.key not in r.text
