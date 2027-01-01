"""Credentials typed into custom headers must not come back out of the API."""
from datetime import datetime
from types import SimpleNamespace

import pytest

from app.schemas import HIDDEN, ModelOut


def _out(headers):
    row = SimpleNamespace(
        id="m1", name="x", provider="custom", model_name="x", base_url="https://example.com",
        key_last4=None, is_default=False, created_at=datetime(2027, 1, 1),
        request_config={"method": "POST", "headers": headers, "body_template": "{}", "response_path": ""},
    )
    return row, ModelOut.model_validate(row)


@pytest.mark.parametrize("name,value", [
    ("Authorization", "Bearer FAKE-SECRET-123"),
    ("X-API-Key", "FAKE-SECRET-123"),
    ("Cookie", "session=FAKE-SECRET-123"),
    ("X-Anything", "FAKE-SECRET-123 {{api_key}}"),
])
def test_literal_header_values_are_hidden(name, value):
    _, out = _out({name: value})
    assert out.request_config["headers"] == {name: HIDDEN}
    assert "FAKE-SECRET-123" not in out.model_dump_json()


@pytest.mark.parametrize("name,value", [
    ("Authorization", "Bearer {{api_key}}"),
    ("X-API-Key", "{{api_key}}"),
    ("Content-Type", "application/json"),
])
def test_placeholders_and_plain_headers_still_show(name, value):
    _, out = _out({name: value})
    assert out.request_config["headers"] == {name: value}


def test_stored_config_is_not_changed():
    row, _ = _out({"Authorization": "Bearer FAKE-SECRET-123"})
    assert row.request_config["headers"]["Authorization"] == "Bearer FAKE-SECRET-123"


def test_models_without_config_still_work():
    row, _ = _out({})
    row.request_config = None
    assert ModelOut.model_validate(row).request_config is None
