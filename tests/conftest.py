import httpx
import pytest
from support import BASE_URL, OPERATOR_KEY, Terminal, bearer, random_id


@pytest.fixture(scope="session")
def anonymous():
    with httpx.Client(base_url=BASE_URL, timeout=10) as client:
        yield client


@pytest.fixture(scope="session")
def operator():
    with httpx.Client(base_url=BASE_URL, headers=bearer(OPERATOR_KEY), timeout=10) as client:
        yield client


@pytest.fixture(scope="session")
def openapi(anonymous):
    return anonymous.get("/openapi.json").raise_for_status().json()


@pytest.fixture
def new_terminal(operator):
    """Provisions terminals with their own merchant and key, and removes them afterwards."""
    made = []

    def _new() -> Terminal:
        terminal_id = random_id("SEC", 8)
        merchant_id = random_id("SECMERCHANT", 15)
        r = operator.put(f"/v1/terminals/{terminal_id}", json={"merchant_id": merchant_id})
        assert r.status_code == 200, f"provisioning {terminal_id}: {r.status_code} {r.text}"
        terminal = Terminal(terminal_id, merchant_id, r.json()["api_key"])
        made.append(terminal)
        return terminal

    yield _new
    for terminal in made:
        terminal.http.close()
        operator.delete(f"/v1/terminals/{terminal.terminal_id}")


@pytest.fixture
def terminal(new_terminal):
    return new_terminal()
