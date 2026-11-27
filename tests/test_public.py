"""Public tests for the redirect chain helpers."""

from redirchain import (
    chain_batch,
    check_hops,
    check_scheme,
    check_target,
    parse_chain,
    resolve,
)

POLICY = {
    "max_hops": 3,
    "allowed_schemes": ["https"],
    "allowed_hosts": ["a.test", "b.test"],
}


def test_public_parse_chain_builds_hops_and_rejects_empty_chain():
    hops = parse_chain(["https://a.test/one", "https://b.test/two"])
    assert [(hop["scheme"], hop["host"], hop["path"]) for hop in hops] == [
        ("https", "a.test", "/one"),
        ("https", "b.test", "/two"),
    ]
    assert parse_chain([]) == []
    assert resolve(parse_chain([]), POLICY)["ok"] is False


def test_public_hop_limit_rejects_chain_over_max_hops():
    chain = parse_chain([f"https://a.test/{index}" for index in range(6)])
    assert check_hops(chain, POLICY) is False
    assert check_hops(chain[:3], POLICY) is True


def test_public_target_check_rejects_lookalike_host():
    assert check_target("https://a.test/page", POLICY) is True
    assert check_target("https://a.test.evil.test/page", POLICY) is False


def test_public_scheme_whitelist_rejects_plain_http():
    assert check_scheme("https", POLICY) is True
    assert check_scheme("http", POLICY) is False


def test_public_batch_keeps_requests_independent():
    first = parse_chain(["https://a.test/one"])
    second = parse_chain(["https://b.test/two", "https://a.test/three"])
    report = chain_batch([first, second], POLICY)
    assert report["results"][0]["hops"] == 1
    assert report["results"][1]["hops"] == 2
    assert report["results"][1]["visited"] == [
        "https://b.test/two",
        "https://a.test/three",
    ]