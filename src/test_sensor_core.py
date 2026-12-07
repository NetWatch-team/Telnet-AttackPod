"""Resilience Core unit and integration tests for NetWatch Telnet-AttackPod."""

from __future__ import annotations

import json
import os
import socket
import sqlite3
import sys
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests

sys.path.insert(0, os.path.dirname(__file__))

import monitor
from sensor_core import (
    AttackSpool,
    ConfigurationError,
    PublicIPResolver,
    ResilientForwarder,
    SensorHeartbeatWorker,
    SensorWatchdog,
    resolve_collector_urls,
    validate_configuration,
)


def _make_payload(idx: int = 1, destination: str = "198.51.100.10") -> dict:
    return {
        "timestamp": "2026-12-07T20:00:00",
        "uuid": "550e8400-e29b-41d4-a716-446655440000",
        "tlp": "CLEAR",
        "source": f"203.0.113.{(idx % 250) + 1}",
        "destination": destination,
        "attack_type": "TELNET_BRUTE_FORCE",
        "source_type": "IP",
        "test_mode": False,
        "evidence": f"Telnet login attempt by username 'root' from ip '203.0.113.{(idx % 250) + 1}'",
        "metadata": {"username": "root", "password": f"secret-{idx}", "source_port": 50000 + idx},
    }


def _make_response(status_code: int, json_body: dict | None = None, text: str = "", headers: dict | None = None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = text
    resp.headers = headers or {}
    if json_body is not None:
        resp.json.return_value = json_body
    else:
        resp.json.side_effect = ValueError("No JSON")
    return resp


# ---------------------------------------------------------------------------
# Configuration Validation & URL Resolution
# ---------------------------------------------------------------------------


def test_validate_configuration_rejects_missing_and_placeholders():
    with pytest.raises(ConfigurationError):
        validate_configuration(env={})

    for bad_auth, bad_uuid in [
        ("<API_KEY>", "550e8400-e29b-41d4-a716-446655440000"),
        ("valid-token-abc", "<SENSOR_UUID>"),
        ("your-api-key", "550e8400-e29b-41d4-a716-446655440000"),
        ("valid-token-abc", "changeme"),
    ]:
        with pytest.raises(ConfigurationError):
            validate_configuration(
                env={
                    "NETWATCH_COLLECTOR_AUTHORIZATION": bad_auth,
                    "SENSOR_UUID": bad_uuid,
                }
            )


def test_validate_configuration_accepts_valid_values():
    validate_configuration(
        env={
            "NETWATCH_COLLECTOR_AUTHORIZATION": "real-sensor-key-98765",
            "SENSOR_UUID": "550e8400-e29b-41d4-a716-446655440000",
        }
    )


def test_resolve_collector_urls_precedence():
    assert resolve_collector_urls(env={}) == [
        "https://api.netwatch.team",
        "https://api.netwatch.de",
    ]
    assert resolve_collector_urls(env={"NETWATCH_COLLECTOR_URL": "https://legacy.example.com/"}) == [
        "https://legacy.example.com"
    ]
    assert resolve_collector_urls(
        env={
            "NETWATCH_COLLECTOR_URLS": " https://a.example.com/ , https://b.example.com ",
            "NETWATCH_COLLECTOR_URL": "https://ignored.example.com",
        }
    ) == ["https://a.example.com", "https://b.example.com"]


# ---------------------------------------------------------------------------
# AttackSpool (SQLite WAL)
# ---------------------------------------------------------------------------


def test_attack_spool_wal_persistence_across_reopen(tmp_path: Path):
    db_file = tmp_path / "netwatch" / "spool.db"
    spool = AttackSpool(db_path=str(db_file), max_size=100)
    assert not spool.is_in_memory

    spool.enqueue(_make_payload(1))
    spool.enqueue(_make_payload(2))
    assert spool.depth() == 2

    # Verify WAL journal mode is active
    conn = sqlite3.connect(str(db_file))
    mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
    conn.close()
    assert str(mode).lower() == "wal"

    spool.close()

    # Reopen and verify data survived cleanly
    reopened = AttackSpool(db_path=str(db_file), max_size=100)
    assert reopened.depth() == 2
    batch = reopened.peek_batch(limit=10)
    assert len(batch) == 2
    assert batch[0][1]["metadata"]["password"] == "secret-1"
    assert batch[1][1]["metadata"]["password"] == "secret-2"

    reopened.ack_batch([batch[0][0]])
    assert reopened.depth() == 1
    reopened.close()


def test_attack_spool_drop_oldest_eviction(tmp_path: Path):
    db_file = tmp_path / "spool.db"
    spool = AttackSpool(db_path=str(db_file), max_size=3)

    for i in range(1, 6):
        spool.enqueue(_make_payload(i))

    assert spool.depth() == 3
    batch = spool.peek_batch(limit=10)
    passwords = [item["metadata"]["password"] for _, item in batch]
    assert passwords == ["secret-3", "secret-4", "secret-5"]
    spool.close()


def test_attack_spool_fallback_to_memory_when_unwritable(tmp_path: Path):
    blocker = tmp_path / "not_a_dir"
    blocker.write_text("blocker", encoding="utf-8")
    unwritable_path = str(blocker / "subdir" / "spool.db")

    spool = AttackSpool(db_path=unwritable_path, max_size=50)
    assert spool.is_in_memory
    assert spool.db_path == ":memory:"

    spool.enqueue(_make_payload(1))
    assert spool.depth() == 1
    batch = spool.peek_batch(limit=5)
    assert len(batch) == 1
    spool.ack_batch([batch[0][0]])
    assert spool.depth() == 0
    spool.close()


def test_attack_spool_concurrent_producers_and_consumer(tmp_path: Path):
    db_file = tmp_path / "concurrent.db"
    spool = AttackSpool(db_path=str(db_file), max_size=5000)

    total_per_producer = 60
    num_producers = 3
    total_expected = total_per_producer * num_producers
    consumed: list[int] = []
    errors: list[Exception] = []
    done_producing = threading.Event()

    def producer(worker_id: int) -> None:
        try:
            for i in range(total_per_producer):
                spool.enqueue(_make_payload(worker_id * 1000 + i))
        except Exception as exc:
            errors.append(exc)

    def consumer() -> None:
        try:
            while not done_producing.is_set() or spool.depth() > 0:
                batch = spool.peek_batch(limit=15)
                if batch:
                    ids = [row_id for row_id, _ in batch]
                    spool.ack_batch(ids)
                    consumed.extend(ids)
                else:
                    time.sleep(0.005)
        except Exception as exc:
            errors.append(exc)

    c_thread = threading.Thread(target=consumer)
    c_thread.start()
    p_threads = [threading.Thread(target=producer, args=(w,)) for w in range(num_producers)]
    for t in p_threads:
        t.start()
    for t in p_threads:
        t.join(timeout=10)
    done_producing.set()
    c_thread.join(timeout=10)

    spool.close()
    assert not errors
    assert len(consumed) == total_expected


# ---------------------------------------------------------------------------
# PublicIPResolver
# ---------------------------------------------------------------------------


def test_public_ip_resolver_static_ip_never_calls_network(tmp_path: Path):
    mock_session = MagicMock()
    resolver = PublicIPResolver(
        collector_urls=["https://api.netwatch.team"],
        state_path=str(tmp_path / "state.json"),
        static_ip="198.51.100.42",
        session=mock_session,
    )
    assert resolver.start() is None
    assert resolver.wait_initial(timeout=0.5) == "198.51.100.42"
    assert resolver.get_ip() == "198.51.100.42"
    mock_session.get.assert_not_called()


def test_public_ip_resolver_non_blocking_when_backend_down(tmp_path: Path):
    mock_session = MagicMock()
    mock_session.get.side_effect = requests.ConnectionError("backend unreachable")
    resolver = PublicIPResolver(
        collector_urls=["https://primary.example", "https://secondary.example"],
        state_path=str(tmp_path / "state.json"),
        refresh_seconds=60,
        static_ip="",
        session=mock_session,
        initial_retry_backoff=0.05,
        max_retry_backoff=0.1,
    )
    resolver.start()
    start = time.monotonic()
    ip = resolver.wait_initial(timeout=0.15)
    elapsed = time.monotonic() - start
    resolver.stop()

    assert ip is None
    assert elapsed < 1.0


def test_public_ip_resolver_failover_and_disk_cache(tmp_path: Path):
    state_file = tmp_path / "state.json"
    mock_session = MagicMock()
    mock_session.get.side_effect = [
        requests.ConnectionError("primary down"),
        _make_response(200, json_body={"ip": "198.51.100.77"}),
    ]
    resolver = PublicIPResolver(
        collector_urls=["https://primary.example", "https://secondary.example"],
        state_path=str(state_file),
        static_ip="",
        session=mock_session,
    )
    assert resolver.refresh_once() == "198.51.100.77"
    assert state_file.exists()

    down_session = MagicMock()
    down_session.get.side_effect = requests.ConnectionError("all down")
    resolver2 = PublicIPResolver(
        collector_urls=["https://primary.example"],
        state_path=str(state_file),
        static_ip="",
        session=down_session,
    )
    assert resolver2.get_ip() == "198.51.100.77"
    assert resolver2.wait_initial(timeout=0.1) == "198.51.100.77"


def test_public_ip_resolver_periodic_refresh(tmp_path: Path):
    state_file = tmp_path / "state.json"
    mock_session = MagicMock()
    mock_session.get.side_effect = [
        _make_response(200, json_body={"ip": "198.51.100.1"}),
        _make_response(200, json_body={"ip": "198.51.100.2"}),
        _make_response(200, json_body={"ip": "198.51.100.2"}),
    ]
    resolver = PublicIPResolver(
        collector_urls=["https://primary.example"],
        state_path=str(state_file),
        refresh_seconds=0.05,
        static_ip="",
        session=mock_session,
    )
    resolver.start()
    try:
        assert resolver.wait_initial(timeout=1.0) == "198.51.100.1"
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and resolver.get_ip() != "198.51.100.2":
            time.sleep(0.02)
        assert resolver.get_ip() == "198.51.100.2"
    finally:
        resolver.stop()


# ---------------------------------------------------------------------------
# ResilientForwarder (Telnet)
# ---------------------------------------------------------------------------


def test_forwarder_batch_draining_and_headers():
    spool = AttackSpool(db_path=":memory:", max_size=100)
    spool.enqueue(_make_payload(1))
    spool.enqueue(_make_payload(2))
    spool.enqueue(_make_payload(3))

    mock_session = MagicMock()
    mock_session.post.return_value = _make_response(200, json_body={"status": "success", "accepted": 3})

    forwarder = ResilientForwarder(
        spool=spool,
        path_fragment="telnet_bruteforce",
        sensor_type="TELNET",
        collector_urls=["https://api.netwatch.team"],
        authorization="secret-key-123",
        sensor_version="2.4.0",
        sensor_variant="lts",
        session=mock_session,
    )

    assert forwarder.process_once() is True
    assert spool.depth() == 0

    call_args = mock_session.post.call_args
    assert call_args.args[0] == "https://api.netwatch.team/v2/add_attack/batch"
    assert len(call_args.kwargs["json"]["attacks"]) == 3
    headers = call_args.kwargs["headers"]
    assert headers["Authorization"] == "secret-key-123"
    assert headers["User-Agent"] == "NetWatch-TELNET-AttackPod/2.4.0"
    assert headers["X-Sensor-Version"] == "2.4.0"
    assert headers["X-Sensor-Variant"] == "lts"
    assert call_args.kwargs["timeout"] == (3.0, 10.0)
    spool.close()


def test_forwarder_batch_404_transparent_single_fallback():
    spool = AttackSpool(db_path=":memory:", max_size=100)
    spool.enqueue(_make_payload(1))
    spool.enqueue(_make_payload(2))

    mock_session = MagicMock()
    mock_session.post.side_effect = [
        _make_response(404, text="Not Found"),
        _make_response(200, json_body={"status": "ok"}),
        _make_response(200, json_body={"status": "ok"}),
    ]

    forwarder = ResilientForwarder(
        spool=spool,
        path_fragment="telnet_bruteforce",
        sensor_type="TELNET",
        collector_urls=["https://legacy.netwatch.team"],
        authorization="key",
        session=mock_session,
    )

    assert forwarder.process_once() is True
    assert spool.depth() == 1
    assert forwarder.process_once() is True
    assert spool.depth() == 0

    urls = [c.args[0] for c in mock_session.post.call_args_list]
    assert urls == [
        "https://legacy.netwatch.team/v2/add_attack/batch",
        "https://legacy.netwatch.team/v2/add_attack/telnet_bruteforce",
        "https://legacy.netwatch.team/v2/add_attack/telnet_bruteforce",
    ]
    spool.close()


def test_forwarder_multi_endpoint_failover_and_circuit_breaker():
    spool = AttackSpool(db_path=":memory:", max_size=100)
    for i in range(6):
        spool.enqueue(_make_payload(i))

    mock_session = MagicMock()

    def post_side_effect(url, **kwargs):
        if url.startswith("https://primary.example"):
            return _make_response(503, text="Primary down")
        return _make_response(200, json_body={"status": "ok"})

    mock_session.post.side_effect = post_side_effect

    forwarder = ResilientForwarder(
        spool=spool,
        path_fragment="telnet_bruteforce",
        sensor_type="TELNET",
        collector_urls=["https://primary.example", "https://secondary.example"],
        authorization="key",
        batch_size=1,
        circuit_failure_threshold=2,
        circuit_recovery_seconds=30.0,
        session=mock_session,
    )

    assert forwarder.process_once() is True
    assert forwarder.process_once() is True
    assert forwarder._breakers["https://primary.example"].is_open() is True

    mock_session.post.reset_mock()
    assert forwarder.process_once() is True
    assert mock_session.post.call_count == 1
    assert mock_session.post.call_args.args[0].startswith("https://secondary.example")

    forwarder._breakers["https://primary.example"].opened_at = time.monotonic() - 31.0
    assert forwarder._breakers["https://primary.example"].is_open() is False
    spool.close()


def test_forwarder_429_retry_after_honored():
    spool = AttackSpool(db_path=":memory:", max_size=100)
    spool.enqueue(_make_payload(1))

    mock_session = MagicMock()
    mock_session.post.return_value = _make_response(429, text="Rate limited", headers={"Retry-After": "12"})

    forwarder = ResilientForwarder(
        spool=spool,
        path_fragment="telnet_bruteforce",
        sensor_type="TELNET",
        collector_urls=["https://api.netwatch.team"],
        authorization="key",
        session=mock_session,
    )

    with patch.object(forwarder, "_wait", return_value=False) as mock_wait:
        assert forwarder.process_once() is False
        mock_wait.assert_called_once_with(12.0)

    assert spool.depth() == 1
    spool.close()


def test_forwarder_401_long_backoff_preserves_events():
    spool = AttackSpool(db_path=":memory:", max_size=100)
    spool.enqueue(_make_payload(1))

    mock_session = MagicMock()
    mock_session.post.return_value = _make_response(401, text="Unauthorized")

    forwarder = ResilientForwarder(
        spool=spool,
        path_fragment="telnet_bruteforce",
        sensor_type="TELNET",
        collector_urls=["https://api.netwatch.team"],
        authorization="bad-key",
        auth_backoff=300.0,
        session=mock_session,
    )

    with patch.object(forwarder, "_wait", return_value=False) as mock_wait:
        assert forwarder.process_once() is False
        mock_wait.assert_called_once_with(300.0)

    assert spool.depth() == 1
    spool.close()


def test_forwarder_400_drops_malformed_event_without_poison_loop():
    spool = AttackSpool(db_path=":memory:", max_size=100)
    spool.enqueue(_make_payload(1))

    mock_session = MagicMock()
    mock_session.post.return_value = _make_response(400, text="Invalid payload")

    forwarder = ResilientForwarder(
        spool=spool,
        path_fragment="telnet_bruteforce",
        sensor_type="TELNET",
        collector_urls=["https://api.netwatch.team"],
        authorization="key",
        session=mock_session,
    )

    assert forwarder.process_once() is True
    assert spool.depth() == 0
    spool.close()


def test_forwarder_flush_and_deferred_ip_population(tmp_path: Path):
    spool = AttackSpool(db_path=":memory:", max_size=100)
    spool.enqueue(_make_payload(1, destination=""))

    resolver = PublicIPResolver(
        collector_urls=["https://api.netwatch.team"],
        state_path=str(tmp_path / "state.json"),
        static_ip="198.51.100.99",
    )
    mock_session = MagicMock()
    mock_session.post.return_value = _make_response(200, json_body={"status": "ok"})

    forwarder = ResilientForwarder(
        spool=spool,
        path_fragment="telnet_bruteforce",
        sensor_type="TELNET",
        collector_urls=["https://api.netwatch.team"],
        authorization="key",
        session=mock_session,
        ip_resolver=resolver,
    )

    remaining = forwarder.flush(timeout=2.0)
    assert remaining == 0
    sent_payload = mock_session.post.call_args.kwargs["json"]
    assert sent_payload["destination"] == "198.51.100.99"
    spool.close()


# ---------------------------------------------------------------------------
# SensorWatchdog
# ---------------------------------------------------------------------------


def test_watchdog_restarts_dead_thread_and_triggers_unrecoverable_when_exhausted():
    unrecoverable_reasons: list[str] = []
    restart_count = 0

    def dead_thread():
        return threading.Thread(target=lambda: None)

    def restart():
        nonlocal restart_count
        restart_count += 1
        return dead_thread()

    wd = SensorWatchdog(
        interval=15.0,
        max_restarts_per_hour=2,
        on_unrecoverable=unrecoverable_reasons.append,
    )
    wd.register_worker(name="resilient-forwarder", get_thread=dead_thread, restart=restart)

    assert wd.check_once() is True
    assert restart_count == 1
    assert wd.check_once() is True
    assert restart_count == 2
    assert wd.check_once() is False
    assert len(unrecoverable_reasons) == 1
    assert "restart budget exhausted" in unrecoverable_reasons[0]


def test_watchdog_port_probe_success_and_failure():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    live_port = srv.getsockname()[1]

    unrecoverable_reasons: list[str] = []
    wd = SensorWatchdog(
        interval=15.0,
        max_port_failures=2,
        on_unrecoverable=unrecoverable_reasons.append,
    )
    wd.register_port(live_port, host="127.0.0.1", name="telnet-listener")

    try:
        assert wd.check_once() is True
        assert not unrecoverable_reasons
    finally:
        srv.close()

    assert wd.check_once() is True
    assert not unrecoverable_reasons
    assert wd.check_once() is False
    assert len(unrecoverable_reasons) == 1
    assert "unreachable" in unrecoverable_reasons[0]


# ---------------------------------------------------------------------------
# SensorHeartbeatWorker (Telnet)
# ---------------------------------------------------------------------------


def test_heartbeat_worker_payload_and_graceful_failure(tmp_path: Path):
    update_state = tmp_path / "update_state.json"
    update_state.write_text(
        json.dumps({"last_update_status": "ok", "last_update_version": "2.4.1"}),
        encoding="utf-8",
    )

    spool = AttackSpool(db_path=":memory:", max_size=100)
    spool.enqueue(_make_payload(1))

    mock_session = MagicMock()
    mock_session.post.return_value = _make_response(200, json_body={"status": "ok"})

    hb = SensorHeartbeatWorker(
        sensor_type="telnet",
        spool=spool,
        collector_urls=["https://api.netwatch.team"],
        authorization="hb-key",
        sensor_version="2.4.1",
        sensor_variant="lts",
        base_image_version="2.4.0",
        update_state_path=str(update_state),
        session=mock_session,
    )

    payload = hb.build_payload()
    assert payload["sensor_type"] == "telnet"
    assert payload["variant"] == "lts"
    assert payload["current_version"] == "2.4.1"
    assert payload["base_image_version"] == "2.4.0"
    assert payload["queue_depth"] == 1
    assert payload["last_update_status"] == "ok"
    assert payload["last_update_version"] == "2.4.1"
    assert payload["arch"].startswith("linux/")
    assert hb.send_heartbeat() is True

    mock_session.post.side_effect = requests.ConnectionError("offline")
    assert hb.send_heartbeat() is False
    spool.close()


# ---------------------------------------------------------------------------
# Monitor Integration with AttackSpool & Deferred Destination IP
# ---------------------------------------------------------------------------


def test_submit_attack_persists_to_target_spool_with_deferred_ip():
    spool = AttackSpool(db_path=":memory:", max_size=100)
    monitor.submit_attack(
        ip="203.0.113.55",
        user="admin",
        password="password123",
        evidence="Telnet login attempt",
        ATTACKPOD_LOCAL_IP="",
        source_port=41234,
        target_spool=spool,
    )
    assert spool.depth() == 1
    batch = spool.peek_batch(limit=5)
    assert batch[0][1]["source"] == "203.0.113.55"
    assert batch[0][1]["destination"] == ""
    assert batch[0][1]["attack_type"] == "TELNET_BRUTE_FORCE"
    spool.close()
