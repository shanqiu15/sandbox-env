"""Tests for the domain allow-list matcher."""

from code_execution_tool.network_policy import compile_allowed_domains


def test_empty_list_matches_nothing() -> None:
    m = compile_allowed_domains([])
    assert m.match("example.com") is False
    assert m.match("") is False


def test_exact_match() -> None:
    m = compile_allowed_domains(["example.com"])
    assert m.match("example.com") is True
    assert m.match("EXAMPLE.COM") is True
    assert m.match("example.com:443") is True
    assert m.match("evil.example.com") is False
    assert m.match("other.com") is False


def test_wildcard_subdomain() -> None:
    m = compile_allowed_domains(["*.npmjs.org"])
    assert m.match("registry.npmjs.org") is True
    assert m.match("cdn.registry.npmjs.org") is True
    assert m.match("npmjs.org") is False
    assert m.match("evil.org") is False


def test_multiple_patterns() -> None:
    m = compile_allowed_domains(["example.com", "*.npmjs.org"])
    assert m.match("example.com") is True
    assert m.match("registry.npmjs.org") is True
    assert m.match("pypi.org") is False


def test_non_match() -> None:
    m = compile_allowed_domains(["example.com"])
    assert m.match("notexample.com") is False
    assert m.match("example.computer") is False


def test_blank_entries_are_ignored() -> None:
    m = compile_allowed_domains(["", "  ", "example.com"])
    assert m.match("example.com") is True
    assert m.match("") is False


def test_port_is_stripped_before_match() -> None:
    m = compile_allowed_domains(["example.com"])
    assert m.match("example.com:8080") is True
