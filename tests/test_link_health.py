from app.link_health import LinkHealth


def test_failure_threshold_fresh_reserve_and_no_automatic_failback():
    state = LinkHealth()
    assert state.observe({"link_a": True, "link_b": True}, 0) == []
    assert state.observe({"link_a": False, "link_b": True}, 10) == []
    assert state.observe({"link_a": False, "link_b": True}, 20) == []
    events = state.observe({"link_a": False, "link_b": True}, 30)
    assert state.active == "link_b"
    assert {event["kind"] for event in events} == {"link_unavailable", "link_switched"}
    state.observe({"link_a": True, "link_b": True}, 40)
    assert state.observe({"link_a": True, "link_b": True}, 50) == [{"kind": "link_recovered", "role": "link_a"}]
    assert state.active == "link_b"


def test_unverified_reserve_is_never_used_and_repeated_events_are_coalesced():
    state = LinkHealth()
    for now in (0, 10):
        state.observe({"link_a": None, "link_b": False}, now)
    events = state.observe({"link_a": None, "link_b": False}, 20)
    assert state.active == "link_a" and state.unavailable
    assert any(event["kind"] == "all_links_unavailable" for event in events)
    assert state.observe({"link_a": None, "link_b": False}, 30) == []
    state.observe({"link_a": False, "link_b": True}, 40)
    assert state.active == "link_a" and state.unavailable
    state.observe({"link_a": False, "link_b": True}, 50)
    assert state.active == "link_b" and not state.unavailable


def test_cooldown_does_not_allow_rapid_repeated_switches():
    state = LinkHealth()
    for now in (0, 10, 20):
        state.observe({"link_a": False, "link_b": True}, now)
    assert state.active == "link_b"
    for now in (30, 40, 50, 60):
        state.observe({"link_a": True, "link_b": False}, now)
    assert state.active == "link_b"
    state.observe({"link_a": True, "link_b": False}, 80)
    assert state.active == "link_a"
