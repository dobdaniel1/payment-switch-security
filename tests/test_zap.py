"""OWASP ZAP API scan, driven by the switch's OpenAPI document and run as the operator.
Medium and High alerts fail the build unless accepted below with a reason."""

import json
import os
import subprocess
from pathlib import Path
from urllib.parse import urlparse

import pytest
from support import BASE_URL, OPERATOR_KEY

pytestmark = pytest.mark.zap

ZAP_IMAGE = os.getenv("ZAP_IMAGE", "ghcr.io/zaproxy/zaproxy:stable")
REPORTS = Path(__file__).resolve().parent.parent / "reports" / "zap"

# plugin id: reason. Keep this short and review it whenever it grows.
ACCEPTED = {
    "10062": "PII Disclosure: the OpenAPI example card is 4111111111111111, the public Visa "
    "test number, so integrators can try the API. No real PAN is ever returned.",
}


def scan_target() -> str:
    url = urlparse(BASE_URL)
    host = "host.docker.internal" if url.hostname in ("localhost", "127.0.0.1") else url.hostname
    return f"{url.scheme}://{host}:{url.port or 80}/openapi.json"


@pytest.fixture(scope="module")
def zap_report(operator):
    REPORTS.mkdir(parents=True, exist_ok=True)
    REPORTS.chmod(0o777)  # ZAP runs as its own user inside the container
    subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--add-host",
            "host.docker.internal:host-gateway",
            "-v",
            f"{REPORTS}:/zap/wrk:rw",
            "-e",
            "ZAP_AUTH_HEADER=Authorization",
            "-e",
            f"ZAP_AUTH_HEADER_VALUE=Bearer {OPERATOR_KEY}",
            ZAP_IMAGE,
            "zap-api-scan.py",
            "-t",
            scan_target(),
            "-f",
            "openapi",
            "-J",
            "zap.json",
            "-r",
            "zap.html",
            "-I",
        ],
        check=True,
        timeout=1800,
    )
    yield json.loads((REPORTS / "zap.json").read_text())
    # The active scan sets hosts to the values in the OpenAPI enum and leaves them there.
    for host in operator.get("/v1/hosts").json():
        operator.patch(f"/v1/hosts/{host['id']}", json={"status": "up"})


def alerts(report: dict) -> list[dict]:
    return [a for site in report["site"] for a in site["alerts"]]


def test_check_that_the_zap_scan_reached_the_v1_endpoints(zap_report):
    urls = {i["uri"] for a in alerts(zap_report) for i in a["instances"]}
    assert any("/v1/" in u for u in urls), "ZAP should have exercised the /v1 endpoints"


def test_check_that_zap_reports_no_unaccepted_medium_or_high_alerts(zap_report):
    found = [
        f"[{a['riskdesc']}] {a['pluginid']} {a['alert']} ({a['count']} instances)"
        for a in alerts(zap_report)
        if int(a["riskcode"]) >= 2 and a["pluginid"] not in ACCEPTED
    ]
    assert not found, "ZAP alerts to fix or accept:\n" + "\n".join(found)
