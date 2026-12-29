from correlate.normalize import COLUMNS, clean_host, clean_user, is_external, normalize_all


def test_host_names_are_reconciled():
    assert clean_host("db-01") == clean_host("DB-01.corp.example") == clean_host(" DB-01 ") == "DB-01"
    assert clean_host("-") is None


def test_user_names_are_reconciled():
    assert clean_user("CORP\\Ana.Abbott") == clean_user("ana.abbott@corp.example") == "ana.abbott"


def test_external_addresses():
    assert is_external("203.0.113.50")
    assert not is_external("10.10.0.40")
    assert not is_external("-")


def test_all_sources_share_one_schema(data_dir):
    events, _ = normalize_all(data_dir)
    assert list(events.columns) == COLUMNS
    assert set(events["source"]) == {"auth", "network", "endpoint"}
    assert events["ts"].is_monotonic_increasing
    assert str(events["ts"].dt.tz) == "UTC"


def test_addresses_resolve_to_host_names(data_dir):
    events, _ = normalize_all(data_dir)
    network = events[events["source"] == "network"]
    internal = network[~network["dst_external"]]
    assert internal["dst_host"].str.match(r"^[A-Z]+-\d+$").all()
    # The endpoint agent reports lowercase names; they must match the other sources.
    assert set(events.loc[events["source"] == "endpoint", "dst_host"]) <= set(
        events.loc[events["source"] == "auth", "dst_host"]
    )
