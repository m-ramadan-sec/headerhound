import json

import pytest

from headerhound.cli import main
from headerhound.client import FetchedResponse, ScanClient
from headerhound.inventory import load_inventory


def _write(path, data):
    path.write_text(json.dumps(data))
    return str(path)


def test_openapi_inventory_extracts_safe_get_routes(tmp_path) -> None:
    path = tmp_path / "openapi.json"
    data = {
        "openapi": "3.0.0",
        "servers": [{"url": "https://api.example.test/v1/"}],
        "paths": {
            "/users": {"get": {"responses": {}}},
            "/users/{id}": {"get": {}},
            "/post": {"post": {}},
            "/skip": "invalid",
            "/health": {"get": {}, "post": {}},
        },
    }
    assert load_inventory(_write(path, data)) == [
        "https://api.example.test/v1/users",
        "https://api.example.test/v1/health",
    ]
    assert load_inventory(_write(path, data), base_url="https://override.example.test/base/") == [
        "https://override.example.test/base/users",
        "https://override.example.test/base/health",
    ]
    swagger = {
        "swagger": "2.0",
        "host": "api.example.test",
        "schemes": ["https"],
        "basePath": "/api",
        "paths": {"/ping": {"get": {}}},
    }
    assert load_inventory(_write(path, swagger)) == ["https://api.example.test/api/ping"]
    assert load_inventory(
        _write(path, {"swagger": "2.0", "host": "api.example.test", "paths": {"/p": {"get": {}}}})
    ) == ["https://api.example.test/p"]
    assert load_inventory(
        _write(
            path,
            {
                "swagger": "2.0",
                "host": "api.example.test",
                "schemes": [],
                "paths": {"/p": {"get": {}}},
            },
        )
    ) == ["https://api.example.test/p"]
    path.write_text(
        json.dumps(
            {
                "openapi": "3.0.0",
                "servers": [{"url": "/relative"}],
                "paths": {"/a": {"get": {}}},
            }
        )
    )
    with pytest.raises(ValueError, match="relative"):
        load_inventory(str(path))
    assert load_inventory(str(path), base_url="https://base.example.test") == [
        "https://base.example.test/a"
    ]


def test_postman_inventory_handles_variables_nested_folders_and_methods(tmp_path) -> None:
    path = tmp_path / "postman.json"
    collection = {
        "info": {"name": "routes", "schema": "https://schema.getpostman.com/"},
        "variable": [{"key": "baseUrl", "value": "https://api.example.test"}],
        "item": [
            {
                "name": "folder",
                "item": [
                    {"request": {"method": "GET", "url": {"raw": "{{baseUrl}}/one?x=1"}}},
                    {"request": {"method": "POST", "url": "{{baseUrl}}/skip"}},
                    {
                        "request": {
                            "method": "HEAD",
                            "url": {
                                "protocol": "https",
                                "host": ["api", "example", "test"],
                                "path": ["two"],
                            },
                        }
                    },
                    {"request": {"method": "GET", "url": "{{missing}}/skip"}},
                    {"request": "{{baseUrl}}/string"},
                    {"request": {"method": "GET", "url": {"raw": "/relative"}}},
                ],
            }
        ],
    }
    urls = load_inventory(_write(path, collection), base_url="https://base.example.test")
    assert urls == [
        "https://api.example.test/one",
        "https://api.example.test/two",
        "https://api.example.test/string",
        "https://base.example.test/relative",
    ]
    collection["variable"] = [{"key": "ordinary", "value": "x"}]
    assert load_inventory(_write(path, collection), base_url="https://base.example.test") == [
        "https://base.example.test/one",
        "https://api.example.test/two",
        "https://base.example.test/string",
        "https://base.example.test/relative",
    ]
    collection["item"] = [{"request": {"method": "POST", "url": "{{baseUrl}}/skip"}}]
    with pytest.raises(ValueError, match="did not contain"):
        load_inventory(_write(path, collection), base_url="https://base.example.test")


def test_inventory_rejects_invalid_and_unsupported_documents(tmp_path) -> None:
    path = tmp_path / "bad.json"
    for bad in [
        {"openapi": "3.0.0"},
        {"openapi": "3.0.0", "servers": [], "paths": "/bad"},
        {"openapi": "3.0.0", "paths": {"/no-get": {"post": {}}}},
        {"info": {"name": "x"}, "item": []},
        {"not": "inventory"},
    ]:
        with pytest.raises(ValueError):
            load_inventory(_write(path, bad))
    with pytest.raises(ValueError):
        load_inventory(
            _write(
                path,
                {
                    "openapi": "3.0.0",
                    "servers": [{"url": "https://a.test/?q=1"}],
                    "paths": {"/a": {"get": {}}},
                },
            )
        )


def test_cli_inventory_scan_and_option_validation(monkeypatch, tmp_path, capsys) -> None:
    calls = []

    def fetch(self, url):
        calls.append(url)
        return FetchedResponse(final_url=url, status_code=200, headers={}, redirects=())

    monkeypatch.setattr("headerhound.cli.ensure_public_target", lambda *a, **k: None)
    monkeypatch.setattr(ScanClient, "fetch", fetch)
    path = tmp_path / "api.json"
    path.write_text(
        json.dumps(
            {
                "openapi": "3.0.0",
                "servers": [{"url": "https://api.example.test"}],
                "paths": {"/a": {"get": {}}, "/b": {"get": {}}},
            }
        )
    )
    assert main(["--inventory", str(path), "--base-url", "https://api.example.test", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert [row["target"] for row in payload["reports"]] == [
        "https://api.example.test/a",
        "https://api.example.test/b",
    ]
    assert calls == ["https://api.example.test/a", "https://api.example.test/b"]
    assert main(["https://example.test/", "--base-url", "https://example.test"]) == 2
    capsys.readouterr()
