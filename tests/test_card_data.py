"""Card data handling, after PCI DSS 3.3 and 3.4: no full PAN shown or stored, no CVV kept after
authorization. Every search here is paired with one that must match, so a search that can never
find anything cannot pass by accident."""

import re
import time
import uuid
from datetime import UTC, datetime

import pytest
from support import database_dump, fresh_pan, sha256, switch_logs


def mask_is_safe(masked: str, pan: str) -> bool:
    """At most the first six and last four digits may show."""
    shown = [i for i, ch in enumerate(masked) if ch.isdigit()]
    allowed = set(range(6)) | set(range(len(pan) - 4, len(pan)))
    return len(masked) == len(pan) and set(shown) <= allowed


@pytest.mark.parametrize("length", [13, 16, 19])
def test_check_that_responses_show_only_a_masked_pan_for_13_16_and_19_digits(terminal, length):
    pan = fresh_pan(length)
    r = terminal.purchase(pan=pan)
    assert r.status_code == 201, r.text
    assert pan not in r.text
    assert mask_is_safe(r.json()["pan_masked"], pan)

    txn_id = r.json()["id"]
    for follow_up in (
        terminal.http.get(f"/v1/transactions/{txn_id}"),
        terminal.http.get("/v1/transactions", params={"limit": 500}),
        terminal.http.post(f"/v1/transactions/{txn_id}/reversal"),
    ):
        assert follow_up.status_code == 200
        assert pan not in follow_up.text


def test_check_that_a_duplicate_reply_shows_only_a_masked_pan(terminal):
    body = terminal.body()
    terminal.http.post("/v1/transactions", json=body)
    replay = terminal.http.post("/v1/transactions", json=body)
    assert replay.json()["duplicate"] is True
    assert body["pan"] not in replay.text


@pytest.mark.parametrize(
    "case, field",
    [
        ("spaces in the pan", "pan"),
        ("pan too long", "pan"),
        ("missing field", "stan"),
        ("bad amount type", "amount"),
        ("bad expiry", "expiry"),
    ],
)
def test_check_that_validation_errors_name_the_field_without_echoing_the_pan(terminal, case, field):
    pan = fresh_pan()
    body = terminal.body(pan=pan)
    if case == "spaces in the pan":
        body["pan"] = " ".join(pan[i : i + 4] for i in range(0, 16, 4))
    elif case == "pan too long":
        body["pan"] = pan + "0000"
    elif case == "missing field":
        del body["stan"]
    elif case == "bad amount type":
        body["amount"] = "ten thousand"
    else:
        body["expiry"] = "2899"
    r = terminal.http.post("/v1/transactions", json=body)
    assert r.status_code == 422
    assert pan not in r.text.replace(" ", ""), f"422 body echoes the PAN: {r.text}"
    assert field in r.text, "the error should still name the field"


def test_check_that_a_malformed_json_error_does_not_echo_the_pan(terminal):
    pan = fresh_pan()
    raw = f'{{"pan": "{pan}", "amount": 100,'
    r = terminal.http.post(
        "/v1/transactions", content=raw, headers={"Content-Type": "application/json"}
    )
    assert r.status_code == 422
    assert pan not in r.text


def test_check_that_a_cvv_sent_with_a_purchase_is_not_echoed(terminal):
    cvv = "8317"
    r = terminal.purchase(cvv=cvv, cvv2=cvv, card_security_code=cvv)
    assert r.status_code == 201
    assert "cvv" not in r.text.lower() and "security_code" not in r.text
    # Whole values only: the CVV's digits can turn up inside a random STAN or RRN.
    values = [str(v) for v in r.json().values()]
    assert cvv not in values, f"a field holds the CVV: {r.text}"


def test_check_that_the_settlement_file_holds_no_full_pan(operator, terminal):
    pan = fresh_pan()
    txn = terminal.purchase(pan=pan).json()
    batch = operator.post("/v1/settlement/batches", json={})
    assert batch.status_code == 201, batch.text
    csv = operator.get(f"/v1/settlement/batches/{batch.json()['id']}/file")
    assert txn["rrn"] in csv.text, "the batch should hold the purchase we just made"
    assert pan not in csv.text


def test_check_that_switch_logs_hold_no_pan_or_cvv(terminal):
    since = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    time.sleep(1)
    pan, cvv = fresh_pan(), "4410"
    terminal.purchase(pan=pan, cvv=cvv)
    terminal.http.post("/v1/transactions", json=terminal.body(pan=pan, expiry="2899"))
    terminal.http.post("/v1/transactions", json=terminal.body(pan=pan + "000"))
    marker = uuid.uuid4().hex
    terminal.http.get(f"/v1/transactions/{marker}")
    time.sleep(1)

    logs = switch_logs(since)
    assert marker in logs, "the log search must find a request made just now"
    assert pan not in logs
    # A logged body or form would show the field with its value, as cvv: 4410 or cvv=4410.
    assert not re.search(r"""cvv["']?\s*[:=]""", logs, re.IGNORECASE)


def test_check_that_the_database_holds_no_pan_cvv_or_unkeyed_pan_hash(terminal):
    pan, cvv = fresh_pan(), "5926"
    txn = terminal.purchase(pan=pan, cvv=cvv).json()
    dump = database_dump()
    assert txn["rrn"] in dump, "the dump must hold the purchase we just made"
    assert pan not in dump
    assert sha256(pan) not in dump, "an unkeyed SHA-256 of a PAN can be reversed by brute force"

    columns = "\n".join(line for line in dump.splitlines() if line.startswith("COPY "))
    assert "pan_masked" in columns, "the column search must see the transactions table"
    assert not re.search(r"cvv|cvc|cid|security_code", columns, re.IGNORECASE)
    row = next(line for line in dump.splitlines() if txn["rrn"] in line)
    assert cvv not in row.split("\t")


def test_check_that_the_database_holds_no_plain_terminal_key(terminal):
    dump = database_dump()
    assert terminal.terminal_id in dump, "the dump must hold the terminal we just made"
    assert terminal.key not in dump
