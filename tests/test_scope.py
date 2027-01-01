import json

import pytest

from headerhound.scope import Scope, ScopeError, load_scope, origin_key


def test_origin_key_and_scope_authorization_boundaries() -> None:
    assert origin_key("HTTPS://Example.test/path") == "https://example.test:443"
    assert origin_key("http://[::1]:8000/") == "http://[::1]:8000"
    scope = Scope(["https://example.test"], ["/api", "/health/"], max_requests=3)
    assert scope.restricted
    assert scope.authorize("https://example.test:443/api/items") == "https://example.test:443"
    assert scope.authorize("https://example.test/health") == "https://example.test:443"
    for url in (
        "https://example.test/apix",
        "https://other.test/api",
        "https://example.test/private",
    ):
        with pytest.raises(ScopeError):
            scope.authorize(url)
    assert scope.reserve("https://example.test/api/a") == "https://example.test:443"
    assert scope.reserve("https://example.test/api/b") == "https://example.test:443"
    assert scope.reserve("https://example.test/api/c") == "https://example.test:443"
    with pytest.raises(ScopeError, match="budget exceeded"):
        scope.reserve("https://example.test/api/d")


def test_scope_budgets_and_unrestricted_mode() -> None:
    scope = Scope(None, None, max_requests=2, max_requests_per_origin=1)
    assert not scope.restricted
    assert scope.reserve("https://a.test/") == "https://a.test:443"
    with pytest.raises(ScopeError, match="this origin"):
        scope.reserve("https://a.test/other")
    assert scope.reserve("https://b.test/") == "https://b.test:443"
    with pytest.raises(ScopeError, match="budget exceeded"):
        scope.reserve("https://b.test/other")

    planned = Scope(["https://a.test"], max_requests=4, max_requests_per_origin=2)
    planned.check_plan(["https://a.test/one"], 2)
    with pytest.raises(ScopeError, match="planned request"):
        planned.check_plan(["https://a.test/one"], 5)
    with pytest.raises(ScopeError, match="per-origin"):
        planned.check_plan(["https://a.test/one", "https://a.test/two"], 2)
    with pytest.raises(ScopeError, match="outside"):
        planned.check_plan(["https://outside.test/"], 1)


def test_scope_validation_rejects_invalid_configuration() -> None:
    with pytest.raises(ValueError):
        origin_key("https:///missing")
    with pytest.raises(ScopeError):
        origin_key("https://example.test:bad/")
    for args in [
        ([], None),
        (["https://a.test", "https://a.test"], None),
        (["https://a.test/path"], None),
        (["https://a.test"], [""]),
        (["https://a.test"], ["relative"]),
        (["https://a.test"], ["/bad?query"]),
        (["https://a.test"], [f"/{i}" for i in range(33)]),
    ]:
        with pytest.raises(ValueError):
            Scope(args[0], args[1])
    with pytest.raises(ValueError):
        Scope(["https://a.test"], max_requests=0)
    with pytest.raises(ValueError):
        Scope(["https://a.test"], max_requests_per_origin=0)
    with pytest.raises(ValueError):
        Scope(["https://a.test"], min_interval=0.1)
    with pytest.raises(ValueError):
        Scope(["https://a.test"], min_interval=True)
    with pytest.raises(ValueError):
        Scope(["https://a.test"], min_interval=float("nan"))


def test_load_scope_and_invalid_files(tmp_path) -> None:
    path = tmp_path / "scope.json"
    path.write_text(
        json.dumps(
            {
                "origins": ["https://a.test"],
                "path_prefixes": ["/api"],
                "max_requests": 5,
                "max_requests_per_origin": 2,
                "min_interval": 0.5,
            }
        )
    )
    scope = load_scope(str(path))
    assert scope.origins == frozenset({"https://a.test:443"})
    assert scope.min_interval == 0.5
    for bad in [
        [],
        {"path_prefixes": ["/"]},
        {"origins": "https://a.test"},
        {"origins": [1]},
        {"origins": ["https://a.test"], "unknown": True},
        {"origins": ["https://a.test"], "max_requests": 0},
    ]:
        path.write_text(json.dumps(bad))
        with pytest.raises(ValueError):
            load_scope(str(path))
