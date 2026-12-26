"""Contract, auth, WORM, tamper, concurrency, and TLS tests for M8 Evidence API."""

from __future__ import annotations

import asyncio
import datetime
import gzip
import hashlib
import ipaddress
import json
import shutil
import socket
import ssl
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from jsonschema import Draft202012Validator, FormatChecker
from scapy.utils import wrpcap
from tests.fixtures.gen_pcaps import build_beacon, corp_rsn
from vwise_wids.config import WidsConfig
from vwise_wids.m2_inventory.sign import generate_keypair, sign_file
from vwise_wids.m8_api.auth import TokenAuthManager
from vwise_wids.main import build_runtime
from vwise_wids.models import utc_now_iso

REPO_ROOT = Path(__file__).resolve().parents[3]
BASE_INV = REPO_ROOT / "wids" / "config" / "ap_inventory.yaml"
BASE_POL = REPO_ROOT / "wids" / "config" / "policy.yaml"
SCHEMAS_DIR = REPO_ROOT / "wids" / "schemas"


def _setup_cfg(tmp_path: Path) -> tuple[WidsConfig, TokenAuthManager]:
    inv = tmp_path / "ap_inventory.yaml"
    shutil.copy(BASE_INV, inv)
    generate_keypair(tmp_path / "inv.key", tmp_path / "inventory.pub")
    sign_file(inv, tmp_path / "inv.key", tmp_path / "ap_inventory.yaml.sig")

    cfg = WidsConfig(
        db_path=str(tmp_path / "wids.db"),
        evidence_dir=str(tmp_path / "evidence"),
        pcap_ring_dir=str(tmp_path / "pcap_ring"),
        inventory_path=str(inv),
        inventory_sig_path=str(tmp_path / "ap_inventory.yaml.sig"),
        inventory_pub_path=str(tmp_path / "inventory.pub"),
        policy_path=str(BASE_POL),
        max_events_batch=5,
        max_frames_batch_bytes=4096,
    )
    auth = TokenAuthManager()
    auth.add_in_memory_token("sensor", "tok-ingest-1", {"ingest"})
    auth.add_in_memory_token("reader", "tok-read-1", {"read"})
    auth.add_in_memory_token("tester", "tok-test-1", {"read", "test"})
    return cfg, auth


async def test_m8_auth_worm_limits_and_evidence_bundle(tmp_path: Path) -> None:
    cfg, auth = _setup_cfg(tmp_path)
    app, ctx, modules = build_runtime(cfg, auth_manager=auth, start_tailers=False)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # 1. Health is unauthenticated
            r_health = await client.get("/api/v1/health")
            assert r_health.status_code == 200
            assert r_health.json()["status"] == "ok"

            # 2. Missing / invalid / wrong-scope auth -> 401 / 403 problem+json
            r_no_auth = await client.get("/api/v1/events")
            assert r_no_auth.status_code == 401
            assert r_no_auth.headers["content-type"].startswith("application/problem+json")

            r_bad_tok = await client.get("/api/v1/events", headers={"Authorization": "Bearer wrong-token"})
            assert r_bad_tok.status_code == 401

            r_wrong_scope = await client.post(
                "/api/v1/events",
                headers={"Authorization": "Bearer tok-read-1"},
                json={"events": []},
            )
            assert r_wrong_scope.status_code == 403

            # 3. Schema rejection (422) & size cap (413)
            r_422 = await client.post(
                "/api/v1/events",
                headers={"Authorization": "Bearer tok-ingest-1"},
                json={"events": [{"bad": "payload"}]},
            )
            assert r_422.status_code == 422

            too_many = [
                {"ts_utc": utc_now_iso(), "source": "radius", "type": "radius.accept"} for _ in range(6)
            ]
            r_413 = await client.post(
                "/api/v1/events",
                headers={"Authorization": "Bearer tok-ingest-1"},
                json={"events": too_many},
            )
            assert r_413.status_code == 413

            r_frames_413 = await client.post(
                "/api/v1/frames",
                headers={"Authorization": "Bearer tok-ingest-1"},
                content=b"x" * 5000,
            )
            assert r_frames_413.status_code == 413

            # 4. WORM: no PUT/PATCH/DELETE
            for verb in ("put", "patch", "delete"):
                r_worm = await getattr(client, verb)("/api/v1/events")
                assert r_worm.status_code == 405
                r_worm_ev = await getattr(client, verb)("/api/v1/evidence/W-07")
                assert r_worm_ev.status_code == 405

            # 5. Test lifecycle + frames ingest + evil twin detection + bundle verification
            r_begin = await client.post(
                "/api/v1/tests/W-07/begin",
                headers={"Authorization": "Bearer tok-test-1"},
            )
            assert r_begin.status_code == 200

            pcap_file = tmp_path / "et.pcap"
            wrpcap(
                str(pcap_file),
                [
                    build_beacon(
                        bssid="02:00:00:00:99:01",
                        ssid="VWISE-CORPORATE",
                        channel=36,
                        rsn_bytes=corp_rsn(),
                        ts=time.time(),
                    )
                ],
            )
            gz_bytes = gzip.compress(pcap_file.read_bytes())

            # Concurrency: post frames and events simultaneously
            ev_payload = {
                "events": [
                    {
                        "ts_utc": utc_now_iso(),
                        "source": "radius",
                        "type": "radius.accept",
                        "sta_mac": "02:00:00:00:30:01",
                    }
                ]
            }
            r_fr, r_ev = await asyncio.gather(
                client.post(
                    "/api/v1/frames",
                    headers={
                        "Authorization": "Bearer tok-ingest-1",
                        "Content-Type": "application/vnd.tcpdump.pcap",
                    },
                    content=gz_bytes,
                ),
                client.post(
                    "/api/v1/events",
                    headers={"Authorization": "Bearer tok-ingest-1"},
                    json=ev_payload,
                ),
            )
            assert r_fr.status_code == 200
            assert r_ev.status_code == 200

            await asyncio.sleep(0.25)

            r_end = await client.post(
                "/api/v1/tests/W-07/end",
                headers={"Authorization": "Bearer tok-test-1"},
            )
            assert r_end.status_code == 200
            bundle_id = r_end.json()["bundle_id"]

            r_man = await client.get(
                f"/api/v1/evidence/{bundle_id}",
                headers={"Authorization": "Bearer tok-read-1"},
            )
            assert r_man.status_code == 200
            manifest = r_man.json()
            schema = json.loads((SCHEMAS_DIR / "evidence_bundle.schema.json").read_text(encoding="utf-8"))
            Draft202012Validator(schema, format_checker=FormatChecker()).validate(manifest)

            # Every item downloads cleanly with matching SHA-256
            for item in manifest["items"]:
                rf = await client.get(
                    f"/api/v1/evidence/{bundle_id}/files/{item['name']}",
                    headers={"Authorization": "Bearer tok-read-1"},
                )
                assert rf.status_code == 200
                assert rf.headers["X-Content-SHA256"] == item["sha256"]
                assert hashlib.sha256(rf.content).hexdigest() == item["sha256"]

            # Integrity verify passes
            r_int = await client.get(
                "/api/v1/integrity/verify",
                headers={"Authorization": "Bearer tok-read-1"},
            )
            assert r_int.status_code == 200
            assert r_int.json()["ok"] is True

            # Metrics + inventory endpoints
            r_met = await client.get(
                "/api/v1/metrics",
                headers={"Authorization": "Bearer tok-read-1"},
            )
            assert r_met.status_code == 200
            assert "vwise_events_total" in r_met.text

            r_inv = await client.get(
                "/api/v1/inventory",
                headers={"Authorization": "Bearer tok-read-1"},
            )
            assert r_inv.status_code == 200
            assert r_inv.json()["verified"] is True

            # Tamper an evidence file on disk -> read fails 500 AND integrity verify fails
            ev_file = Path(cfg.evidence_dir) / bundle_id / "events.jsonl"
            ev_file.write_bytes(b"tampered\n")
            r_tamper_read = await client.get(
                f"/api/v1/evidence/{bundle_id}/files/events.jsonl",
                headers={"Authorization": "Bearer tok-read-1"},
            )
            assert r_tamper_read.status_code == 500
            r_tamper_int = await client.get(
                "/api/v1/integrity/verify",
                headers={"Authorization": "Bearer tok-read-1"},
            )
            assert r_tamper_int.json()["ok"] is False


def _create_ephemeral_ca_and_server_cert(tmp_path: Path) -> tuple[Path, Path, Path]:
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP384R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "V-WISE Test CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA384())
    )

    srv_key = ec.generate_private_key(ec.SECP384R1())
    srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1")), x509.DNSName("localhost")]
            ),
            critical=False,
        )
        .sign(ca_key, hashes.SHA384())
    )

    ca_path = tmp_path / "ca.pem"
    srv_cert_path = tmp_path / "srv.crt"
    srv_key_path = tmp_path / "srv.key"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    srv_cert_path.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    srv_key_path.write_bytes(
        srv_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return ca_path, srv_cert_path, srv_key_path


def test_m8_tls_ca_pinning_enforced(tmp_path: Path) -> None:
    ca_path, srv_cert, srv_key = _create_ephemeral_ca_and_server_cert(tmp_path)
    cfg, auth = _setup_cfg(tmp_path)
    app, _, _ = build_runtime(cfg, auth_manager=auth, start_tailers=False)

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    uv_cfg = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        ssl_certfile=str(srv_cert),
        ssl_keyfile=str(srv_key),
        log_level="error",
    )
    server = uvicorn.Server(uv_cfg)
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    try:
        for _ in range(50):
            if server.started:
                break
            time.sleep(0.05)

        # Client WITHOUT CA pin fails closed
        default_ctx = ssl.create_default_context()
        with (
            pytest.raises(httpx.ConnectError),
            httpx.Client(verify=default_ctx, timeout=2.0, trust_env=False) as c_bad,
        ):
            c_bad.get(f"https://127.0.0.1:{port}/api/v1/health")

        # Client WITH CA pin succeeds
        pinned_ctx = ssl.create_default_context(cafile=str(ca_path))
        with httpx.Client(verify=pinned_ctx, timeout=2.0, trust_env=False) as c_ok:
            r = c_ok.get(f"https://127.0.0.1:{port}/api/v1/health")
            assert r.status_code == 200
    finally:
        server.should_exit = True
        t.join(timeout=3.0)
