from common.db.migrate import connect
from services.dashboard import queries


def _seed_host_verdict_evidence(conn):
    conn.execute("INSERT INTO host (ip_address, is_internal, hostname) VALUES ('10.0.0.5', 1, 'office-laptop')")
    host_id = conn.execute("SELECT host_id FROM host").fetchone()[0]
    conn.execute(
        "INSERT INTO verdict (host_id, decision, layers, attack_class, explanation, created_at) "
        "VALUES (?, 'BLOCK', '[\"L1\",\"L3\"]', 'BRUTE_FORCE', 'signature + model agree', '2026-01-01T00:00:00Z')",
        (host_id,),
    )
    verdict_id = conn.execute("SELECT verdict_id FROM verdict").fetchone()[0]
    conn.execute(
        "INSERT INTO evidence (host_id, layer, evidence_type, signature_id, score, weight, created_at) "
        "VALUES (?, 'L1', 'SIGNATURE', 2032754, 1.0, 3.0, '2026-01-01T00:00:00Z')",
        (host_id,),
    )
    conn.commit()
    return host_id, verdict_id


def _insert_verdict(conn, host_id, created_at):
    conn.execute(
        "INSERT INTO verdict (host_id, decision, layers, attack_class, explanation, created_at) "
        "VALUES (?, 'ALERT', '[\"L1\"]', 'TEST', 'test row', ?)",
        (host_id, created_at),
    )
    conn.commit()
    return conn.execute("SELECT verdict_id FROM verdict ORDER BY verdict_id DESC LIMIT 1").fetchone()[0]


def test_list_alerts_returns_recent_verdicts_with_host_ip():
    conn = connect(":memory:")
    _seed_host_verdict_evidence(conn)

    alerts = queries.list_alerts(conn)

    assert len(alerts) == 1
    assert alerts[0]["host_ip"] == "10.0.0.5"
    assert alerts[0]["decision"] == "BLOCK"
    assert alerts[0]["attack_class"] == "BRUTE_FORCE"


def test_list_alerts_filters_by_host_ip():
    conn = connect(":memory:")
    _seed_host_verdict_evidence(conn)

    assert len(queries.list_alerts(conn, host_ip="10.0.0.5")) == 1
    assert len(queries.list_alerts(conn, host_ip="10.0.0.99")) == 0


def test_list_alerts_before_cursor_excludes_rows_at_or_after_it():
    conn = connect(":memory:")
    host_id, _ = _seed_host_verdict_evidence(conn)  # existing helper, one verdict at 2026-01-01T00:00:00Z
    _insert_verdict(conn, host_id, created_at="2026-01-01T00:01:00Z")  # newer

    page = queries.list_alerts(conn, before=("2026-01-01T00:01:00Z", 0))

    assert [a["created_at"] for a in page] == ["2026-01-01T00:00:00Z"]


def test_list_alerts_before_cursor_breaks_ties_by_verdict_id():
    conn = connect(":memory:")
    host_id, _ = _seed_host_verdict_evidence(conn)
    same_ts = "2026-01-01T00:00:00Z"
    v2 = _insert_verdict(conn, host_id, created_at=same_ts)  # second row, same timestamp

    page = queries.list_alerts(conn, before=(same_ts, v2))

    assert len(page) == 1  # only the earlier-id row at the same timestamp comes back


def test_list_alerts_before_past_oldest_row_returns_empty():
    conn = connect(":memory:")
    _seed_host_verdict_evidence(conn)

    assert queries.list_alerts(conn, before=("2020-01-01T00:00:00Z", 0)) == []


def test_list_alerts_before_cursor_still_returns_an_out_of_order_backfilled_row():
    # A row inserted later (higher verdict_id) but stamped with an earlier created_at
    # (clock skew / backfill) must still show up on a page keyed by that earlier timestamp.
    conn = connect(":memory:")
    host_id, _ = _seed_host_verdict_evidence(conn)  # created_at 2026-01-01T00:00:00Z
    backfilled_id = _insert_verdict(conn, host_id, created_at="2025-12-31T23:59:00Z")

    page = queries.list_alerts(conn, before=("2026-01-01T00:00:00Z", 0))

    assert backfilled_id in [a["verdict_id"] for a in page]


def test_list_alerts_since_ignores_limit_and_returns_everything_in_window():
    conn = connect(":memory:")
    host_id, _ = _seed_host_verdict_evidence(conn)
    for i in range(60):
        _insert_verdict(conn, host_id, created_at=f"2026-01-01T00:{i:02d}:00Z")

    page = queries.list_alerts(conn, limit=None, since="2026-01-01T00:00:00Z")

    assert len(page) == 61  # the seeded row plus all 60, none dropped by the default 50 cap


def test_alert_evidence_returns_evidence_for_that_hosts_flows():
    conn = connect(":memory:")
    host_id, verdict_id = _seed_host_verdict_evidence(conn)

    evidence = queries.alert_evidence(conn, verdict_id)

    assert len(evidence) == 1
    assert evidence[0]["layer"] == "L1"
    assert evidence[0]["signature_id"] == 2032754


def test_list_blocked_hosts_returns_active_blocks_only():
    conn = connect(":memory:")
    host_id, verdict_id = _seed_host_verdict_evidence(conn)
    conn.execute(
        "INSERT INTO block_entry (host_id, verdict_id, offence_count, duration_s, start_time, "
        "expires_at, status) VALUES (?, ?, 1, 300, '2026-01-01T00:00:00Z', '2026-01-01T00:05:00Z', 'ACTIVE')",
        (host_id, verdict_id),
    )
    conn.commit()

    blocked = queries.list_blocked_hosts(conn)

    assert len(blocked) == 1
    assert blocked[0]["ip_address"] == "10.0.0.5"


def test_allowlist_add_list_remove_round_trip():
    conn = connect(":memory:")

    entry_id = queries.add_allowlist_entry(conn, "192.168.1.1", "ISP gateway", added_by=None)
    assert len(queries.list_allowlist(conn)) == 1

    queries.remove_allowlist_entry(conn, entry_id)
    assert len(queries.list_allowlist(conn)) == 0


def test_list_hosts_returns_risk_scores():
    conn = connect(":memory:")
    conn.execute("INSERT INTO host (ip_address, is_internal, risk_score) VALUES ('10.0.0.5', 1, 6.4)")
    conn.commit()

    hosts = queries.list_hosts(conn)

    assert hosts[0]["risk_score"] == 6.4


def test_component_health_reads_from_component_event():
    conn = connect(":memory:")
    conn.execute(
        "INSERT INTO component_event (component, state, detected_at, recovered_at) "
        "VALUES ('enforcer', 'NORMAL', NULL, NULL)"
    )
    conn.commit()

    health = queries.component_health(conn)

    assert health[0]["component"] == "enforcer"


def test_component_health_is_empty_when_nothing_has_published_yet():
    conn = connect(":memory:")

    assert queries.component_health(conn) == []


def test_verdict_has_an_index_on_created_at_for_list_alerts_ordering():
    # list_alerts' ORDER BY / before-cursor / since-range all key off created_at (and verdict_id
    # as a tiebreak) -- without an index this degrades to a full table scan + sort once a query
    # can return more than the old top-50 (unbounded `since`, or paging far back via `before`).
    conn = connect(":memory:")
    indexes = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'index' AND tbl_name = 'verdict'"
    ).fetchall()
    assert any("created_at" in (sql or "") for (sql,) in indexes)


def test_list_models_returns_model_package_rows():
    conn = connect(":memory:")
    conn.execute(
        "INSERT INTO model_package (model_type, version, file_path, feature_list_hash, "
        "extractor_version, is_active) VALUES ('RF', '1.0.0', '/models/rf.joblib', 'abc', '1.0', 1)"
    )
    conn.commit()

    models = queries.list_models(conn)

    assert models[0]["model_type"] == "RF"
    assert models[0]["is_active"] is True
