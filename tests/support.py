"""Shared helpers: settings, test cards and a terminal client."""

import hashlib
import os
import random
import secrets
import subprocess
from datetime import date

import httpx

BASE_URL = os.getenv("SWITCH_URL", "http://localhost:8000")
OPERATOR_KEY = os.getenv("SWITCH_OPERATOR_KEY", "local-operator-key")
API_CONTAINER = os.getenv("SWITCH_API_CONTAINER", "switchsim-api-1")
DB_CONTAINER = os.getenv("SWITCH_DB_CONTAINER", "switchsim-db-1")

# Endpoints a terminal key may call. Everything else, apart from PUBLIC, is for operators.
TERMINAL_OPERATIONS = {
    ("POST", "/v1/transactions"),
    ("GET", "/v1/transactions"),
    ("GET", "/v1/transactions/{txn_id}"),
    ("POST", "/v1/transactions/{txn_id}/reversal"),
    ("POST", "/v1/transactions/{txn_id}/void"),
    ("POST", "/v1/reversals"),
}
PUBLIC_PATHS = {"/health", "/ready"}


def bearer(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"}


def expiry() -> str:
    today = date.today()
    return f"{(today.year + 2) % 100:02d}{today.month:02d}"


def luhn_complete(partial: str) -> str:
    """Append the check digit that makes partial a Luhn-valid PAN."""
    total = 0
    for i, ch in enumerate(reversed(partial)):
        d = int(ch)
        if i % 2 == 0:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return partial + str((10 - total % 10) % 10)


def fresh_pan(length: int = 16) -> str:
    """A Luhn-valid Visa-range PAN made for this run, so a search for it finds only what we sent.
    Generated at run time and never written to a file."""
    body = "4" + "".join(random.choices("0123456789", k=length - 2))
    return luhn_complete(body)


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def random_id(prefix: str, length: int) -> str:
    return (prefix + secrets.token_hex(length).upper())[:length]


def operations(openapi: dict) -> list[tuple[str, str]]:
    return [
        (method.upper(), path)
        for path, item in openapi["paths"].items()
        for method in item
        if method in {"get", "post", "put", "patch", "delete"}
    ]


def concrete(path: str) -> str:
    """Fill path parameters with harmless values that pass the switch's patterns."""
    return (
        path.replace("{txn_id}", "00000000-0000-0000-0000-000000000000")
        .replace("{host_id}", "host-a")
        .replace("{batch_id}", "00000000-0000-0000-0000-000000000000")
        .replace("{terminal_id}", "SECNOONE")
    )


def docker(*args: str) -> str:
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, check=True, timeout=120
    ).stdout


def database_dump() -> str:
    """Every row in the switch database, as pg_dump writes it."""
    return docker("exec", DB_CONTAINER, "pg_dump", "-U", "switch", "--data-only", "switch")


def switch_logs(since: str) -> str:
    result = subprocess.run(
        ["docker", "logs", "--since", since, API_CONTAINER],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    return result.stdout + result.stderr


class Terminal:
    """A provisioned terminal holding its own key."""

    def __init__(self, terminal_id: str, merchant_id: str, key: str):
        self.terminal_id = terminal_id
        self.merchant_id = merchant_id
        self.key = key
        self.http = httpx.Client(base_url=BASE_URL, headers=bearer(key), timeout=10)
        self._stan = random.randint(1, 900_000)

    def next_stan(self) -> str:
        self._stan += 1
        return f"{self._stan:06d}"

    def body(self, **overrides) -> dict:
        return {
            "type": "purchase",
            "pan": fresh_pan(),
            "expiry": expiry(),
            "amount": 10_000,
            "currency": "566",
            "stan": self.next_stan(),
            "terminal_id": self.terminal_id,
            "merchant_id": self.merchant_id,
        } | overrides

    def purchase(self, **overrides) -> httpx.Response:
        return self.http.post("/v1/transactions", json=self.body(**overrides))
