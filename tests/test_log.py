import logging

import pytest

from blocklister.log import ENV_VAR, resolve_level, setup_logging


class FakeConfig:
    def __init__(self, value):
        self.value = value

    def get(self, section, option, default=None):
        return self.value if self.value is not None else default


@pytest.fixture(autouse=True)
def restore_loggers(monkeypatch):
    """Keep logger levels from leaking between tests."""
    monkeypatch.delenv(ENV_VAR, raising=False)
    names = ["blocklister", "watchdog", "urllib3", "requests"]
    saved = {name: logging.getLogger(name).level for name in names}
    yield
    for name, level in saved.items():
        logging.getLogger(name).setLevel(level)


def test_default_level_is_info():
    assert resolve_level() == logging.INFO


def test_level_from_config():
    assert resolve_level(FakeConfig("debug")) == logging.DEBUG


def test_env_var_overrides_config(monkeypatch):
    monkeypatch.setenv(ENV_VAR, "error")
    assert resolve_level(FakeConfig("debug")) == logging.ERROR


def test_unknown_level_falls_back_to_info():
    assert resolve_level(FakeConfig("chatty")) == logging.INFO


def test_setup_logging_only_raises_blocklister_loggers():
    setup_logging(FakeConfig("debug"))
    assert logging.getLogger("blocklister.models").getEffectiveLevel() == logging.DEBUG
    assert logging.getLogger("watchdog.observers.inotify_buffer").getEffectiveLevel() == logging.WARNING
    assert logging.getLogger("urllib3").getEffectiveLevel() == logging.WARNING
