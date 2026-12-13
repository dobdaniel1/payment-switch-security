"""One terminal must not read, charge on behalf of, reverse or void another terminal's transactions
(broken object level authorization, OWASP API1)."""


def test_check_that_a_terminal_cannot_read_another_terminals_transaction(new_terminal):
    owner, other = new_terminal(), new_terminal()
    txn = owner.purchase().json()
    assert owner.http.get(f"/v1/transactions/{txn['id']}").status_code == 200
    # 404, not 403: the other terminal must not learn that the id exists.
    assert other.http.get(f"/v1/transactions/{txn['id']}").status_code == 404


def test_check_that_a_terminal_cannot_reverse_another_terminals_transaction_by_id(
    new_terminal, operator
):
    owner, other = new_terminal(), new_terminal()
    txn = owner.purchase().json()
    assert other.http.post(f"/v1/transactions/{txn['id']}/reversal").status_code == 404
    assert operator.get(f"/v1/transactions/{txn['id']}").json()["status"] == "APPROVED"


def test_check_that_a_terminal_cannot_void_another_terminals_transaction(new_terminal, operator):
    owner, other = new_terminal(), new_terminal()
    txn = owner.purchase().json()
    assert other.http.post(f"/v1/transactions/{txn['id']}/void").status_code == 404
    assert operator.get(f"/v1/transactions/{txn['id']}").json()["status"] == "APPROVED"
    assert owner.http.post(f"/v1/transactions/{txn['id']}/void").json()["status"] == "VOIDED"


def test_check_that_a_terminal_cannot_reverse_another_terminals_purchase_by_stan(
    new_terminal, operator
):
    owner, other = new_terminal(), new_terminal()
    txn = owner.purchase().json()
    theirs = {"terminal_id": owner.terminal_id, "stan": txn["stan"]}
    r = other.http.post("/v1/reversals", json=theirs)
    assert r.status_code == 403
    assert operator.get(f"/v1/transactions/{txn['id']}").json()["status"] == "APPROVED"


def test_check_that_a_terminal_cannot_record_a_reversal_ahead_of_another_terminals_sale(
    new_terminal,
):
    owner, other = new_terminal(), new_terminal()
    stan = owner.next_stan()
    r = other.http.post("/v1/reversals", json={"terminal_id": owner.terminal_id, "stan": stan})
    assert r.status_code == 403
    # Had the advice been recorded, this purchase would be reversed the moment it was approved.
    assert owner.purchase(stan=stan).json()["status"] == "APPROVED"


def test_check_that_a_terminal_cannot_charge_as_another_terminal(new_terminal):
    owner, other = new_terminal(), new_terminal()
    body = other.body(terminal_id=owner.terminal_id, merchant_id=owner.merchant_id)
    assert other.http.post("/v1/transactions", json=body).status_code == 403


def test_check_that_a_terminal_cannot_charge_for_another_merchant(new_terminal):
    owner, other = new_terminal(), new_terminal()
    assert owner.purchase(merchant_id=other.merchant_id).status_code == 403


def test_check_that_a_terminal_lists_only_its_own_transactions(new_terminal):
    owner, other = new_terminal(), new_terminal()
    mine = {owner.purchase().json()["id"] for _ in range(3)}
    theirs = other.purchase().json()["id"]
    listed = owner.http.get("/v1/transactions", params={"limit": 500}).json()
    ids = {t["id"] for t in listed}
    assert mine <= ids
    assert theirs not in ids
    assert {t["terminal_id"] for t in listed} == {owner.terminal_id}


def test_check_that_a_replayed_request_does_not_reveal_another_terminals_result(new_terminal):
    owner, other = new_terminal(), new_terminal()
    original = owner.purchase()
    replay = original.request.content.decode()
    r = other.http.post(
        "/v1/transactions", content=replay, headers={"Content-Type": "application/json"}
    )
    assert r.status_code == 403
    assert original.json()["id"] not in r.text
