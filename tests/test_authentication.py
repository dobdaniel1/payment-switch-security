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


def test_every_endpoint_outside_health_needs_a_key(anonymous, openapi):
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
def test_wrong_or_malformed_keys_are_rejected(anonymous, header):
    r = anonymous.get("/v1/transactions", headers={"Authorization": header})
    assert r.status_code == 401
    assert r.headers.get("www-authenticate", "").startswith("Bearer")


def test_rejection_does_not_say_which_part_was_wrong(anonymous):
    missing = anonymous.get("/v1/transactions")
    wrong = anonymous.get("/v1/transactions", headers=bearer("not-a-real-key"))
    assert missing.json() == wrong.json()


def test_terminal_key_cannot_call_operator_endpoints(terminal, openapi):
    allowed = []
    for method, path in protected(openapi):
        if (method, path) in TERMINAL_OPERATIONS:
            continue
        r = terminal.http.request(method, concrete(path), json={})
        if r.status_code != 403:
            allowed.append(f"{method} {path} -> {r.status_code}")
    assert not allowed, "a terminal key reached operator endpoints:\n" + "\n".join(allowed)


def test_health_and_readiness_stay_open_for_orchestrators(anonymous):
    assert anonymous.get("/health").status_code == 200
    assert anonymous.get("/ready").status_code == 200


def test_rotated_key_stops_working(operator, terminal):
    old = terminal.key
    r = operator.put(
        f"/v1/terminals/{terminal.terminal_id}", json={"merchant_id": terminal.merchant_id}
    )
    new = r.json()["api_key"]
    assert new != old
    with httpx.Client(base_url=BASE_URL, timeout=10) as http:
        assert http.get("/v1/transactions", headers=bearer(old)).status_code == 401
        assert http.get("/v1/transactions", headers=bearer(new)).status_code == 200


def test_removed_terminal_key_stops_working(operator, terminal):
    assert terminal.purchase().status_code == 201
    assert operator.delete(f"/v1/terminals/{terminal.terminal_id}").status_code == 204
    assert terminal.purchase().status_code == 401


def test_keys_are_long_and_unique(new_terminal):
    keys = {new_terminal().key for _ in range(5)}
    assert len(keys) == 5
    assert all(len(k) >= 32 for k in keys)


def test_provisioning_never_shows_a_key_again(operator, terminal):
    r = operator.get("/v1/terminals")
    assert r.status_code == 200
    listed = [t for t in r.json() if t["terminal_id"] == terminal.terminal_id]
    assert listed and terminal.key not in r.text
