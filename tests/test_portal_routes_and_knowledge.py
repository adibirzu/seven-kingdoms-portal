"""Offline route and content contract for the Platform Command Center."""

import importlib
import re
import subprocess
import sys
import types
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "web/static"

ESTATE = {
    "Control Plane": (("cp",), ("Provisioning", "Vault Access", "Guacamole", "SBOM", "Patching")),
    "OCI Coordinator": (("coordinator",), ("MCP", "specialists", "OraFuse")),
    "ObserveAI": (("observeai",), ("Alarms", "OCL Explorer", "Events Timeline", "Connection Globe", "Agent Drawer")),
    "OCI FinOps Agent": (("finops",), ("AgentRunWorker", "FOCUS", "anomaly", "forecast", "GenAI")),
    "OraFuse": (("orafuse",), ("MIT", "26ai", "ORAFUSE_RUNTIME_MODE=oracle", "compatibility")),
    "OCI Compliance Evidence": (
        ("compliance",), ("CIS Foundations", "EU AI Act", "DORA", "NIS2", "GDPR", "ISO 42001", "Sovereign Cloud", "Workload Identity", "IDCS"),
    ),
    "OCI Guardian": (("guardian",), ("CMDB", "Cloud Guard", "VSS", "Data Safe", "OSMH", "CloudSploit", "Threat Hunting")),
    "Guacamole, GOAD & MITRE Caldera": (("guacamole", "caldera"), ("IDCS", "Ludus", "Active Directory")),
    "Observability Pipeline": (("grafana", "jaeger", "prometheus", "openlit", "forge"), ("OTel Collector", "17", "synthetic")),
    "Enterprise CRM Portal": (("crm",), ("FastAPI", "APM RUM", "Logging SDK", "File Manager", "chaos")),
    "OCTO Drone Shop": (("shop",), ("Drone Advisor", "ATP", "Postgres", "CRM", "OraFuse")),
    "Seven Kingdoms Security Lab": ((), ("48+", "OWASP", "MITRE", "GOAD", "OCI APM")),
}


class Page(HTMLParser):
    def __init__(self, source):
        super().__init__()
        self.ids = set()
        self.modules = set()
        self.links = set()
        self.feed(source)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            self.ids.add(attrs["id"])
        if "data-module" in attrs:
            self.modules.add(attrs["data-module"])
        self.links.update(attrs[key] for key in ("href", "src") if attrs.get(key))


@pytest.fixture
def client(monkeypatch, tmp_path):
    import dotenv
    from opentelemetry.sdk.trace import export
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    monkeypatch.syspath_prepend(str(ROOT))
    monkeypatch.setattr(dotenv, "load_dotenv", lambda *args, **kwargs: False)
    monkeypatch.setattr(export, "ConsoleSpanExporter", InMemorySpanExporter)
    monkeypatch.setenv("OCI_CONFIG_FILE", str(tmp_path / "missing-config"))
    for name in (
        "OCI_AUTH_MODE", "OCI_RESOURCE_PRINCIPAL_VERSION", "OCI_LOG_OCID",
        "OCI_COMPARTMENT_OCID", "OCI_APM_ENDPOINT", "OCI_APM_PUBLIC_DATAKEY",
        "OCI_APM_PRIVATE_DATAKEY", "OCI_KEY_FILE", "OCI_KEY_CONTENT",
    ):
        monkeypatch.delenv(name, raising=False)

    try:
        import pymssql  # noqa: F401
    except ImportError:
        fake_pymssql = types.ModuleType("pymssql")
        fake_pymssql.connect = lambda *args, **kwargs: None
        monkeypatch.setitem(sys.modules, "pymssql", fake_pymssql)
    try:
        from opentelemetry.instrumentation.pymssql import PyMSSQLInstrumentor  # noqa: F401
    except ImportError:
        fake_pymssql_instr = types.ModuleType("opentelemetry.instrumentation.pymssql")
        fake_pymssql_instr.PyMSSQLInstrumentor = type(
            "PyMSSQLInstrumentor", (), {"instrument": lambda *a, **kw: None}
        )
        monkeypatch.setitem(
            sys.modules, "opentelemetry.instrumentation.pymssql", fake_pymssql_instr
        )

    app = importlib.import_module("server.main").app
    with TestClient(app) as test_client:
        yield test_client


def test_portal_routes(client):
    root = client.get("/")
    assert root.status_code == 200 and "text/html" in root.headers["content-type"]
    assert root.text == (STATIC / "observability.html").read_text(encoding="utf-8")

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "healthy"
    assert health.json()["html_exists"] is True

    ready = client.get("/ready")
    assert ready.status_code == 200
    assert ready.json()["ready"] is True
    assert ready.json()["checks"]["app"] is True

    vulnerable = client.get("/vulnerable")
    assert vulnerable.status_code == 200
    assert "Seven Kingdoms" in vulnerable.text

    portal = client.get("/portal/")
    assert portal.status_code == 200
    assert "/#estate-directory" in Page(portal.text).links


def test_estate_knowledge_and_navigation(client):
    source = client.get("/").text
    page = Page(source)
    assert "Platform Estate &amp; Live Architecture Directory" in source
    assert {"estate-directory", "estate-search", "estate-category", "estate-dialog",
            "themeOptions", "tierToggle", "cloudGuardToggle", "mindmap"} <= page.ids
    assert {"home", "monitoring", "ebs", "fusion", "loganalytics", "apm",
            "opsinsights", "dbmgmt", "ai", "sevenkingdoms"} <= page.modules
    assert {"#estate-directory", "/vulnerable"} <= page.links

    cards = re.findall(r'<article\b[^>]*\bdata-estate-category="[^"]+"[^>]*>(.*?)</article>', source, re.S)
    assert len(cards) == len(ESTATE)
    for project, (hosts, terms) in ESTATE.items():
        heading = project.replace("&", "&amp;")
        [card] = [card for card in cards if f">{heading}</h3>" in card]
        content = re.sub(r"<[^>]+>", " ", card).casefold()
        for term in (*terms, "Architecture", "Telemetry", "Demo"):
            assert term.casefold() in content, (project, term)
        links = Page(card).links
        for host in hosts:
            assert f"https://{host}.octodemo.cloud" in links, project
        if not hosts:
            assert "/vulnerable" in links


def test_static_assets_links_and_inline_secret_patterns(client):
    for asset in ("observability.css", "observability.js", "seven_kingdoms.css"):
        assert (STATIC / asset).stat().st_size
        assert client.get(f"/static/{asset}").status_code == 200
    subprocess.run(["node", "--check", str(STATIC / "observability.js")], check=True)

    for name in ("observability.html", "portal.html"):
        source = (STATIC / name).read_text(encoding="utf-8")
        page = Page(source)
        for link in page.links:
            target = urlsplit(link)
            assert target.scheme in ("", "https"), link
            assert not (target.username or target.password), link
            if target.path.startswith("/static/"):
                assert (ROOT / "web" / target.path.lstrip("/")).is_file(), link
            elif target.path.startswith("/") and not target.netloc:
                assert target.path in ("/", "/portal/", "/vulnerable"), link
            if not target.scheme and not target.netloc and not target.path and target.fragment:
                assert target.fragment in page.ids, link
    for name in ("observability.html", "observability.css", "observability.js", "portal.html"):
        source = (STATIC / name).read_text(encoding="utf-8")
        assert not re.search(
            r"""-----BEGIN [A-Z ]*PRIVATE KEY-----|ocid1\.[a-z]+\.oc[0-9]+\.|"""
            r"""\b(?:password|api[_-]?key|data[_-]?key|token|secret)\s*[:=]\s*['"][^'"]{8,}['"]""",
            source, re.I,
        ), name
