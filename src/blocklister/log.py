import logging
import os

ENV_VAR = "BLOCKLISTER_LOG_LEVEL"
DEFAULT_LEVEL = "INFO"
LOG_FORMAT = "%(asctime)s %(levelname)-8s %(name)s: %(message)s"

# Third-party loggers that are far too chatty at DEBUG/INFO. watchdog in
# particular logs every inotify event when Flask's debug reloader uses it.
NOISY_LOGGERS = ("watchdog", "urllib3", "requests")


def resolve_level(config=None):
    """
    Return the log level to use, in order of precedence: the
    ``BLOCKLISTER_LOG_LEVEL`` environment variable, the ``log_level`` option
    in the ``[blocklister]`` config section, then ``INFO``.
    """
    name = os.environ.get(ENV_VAR)
    if not name and config is not None:
        name = config.get("blocklister", "log_level", default=None)
    name = (name or DEFAULT_LEVEL).strip().upper()

    level = logging.getLevelName(name)
    if not isinstance(level, int):
        logging.getLogger(__name__).warning(
            "Unknown log level %r, falling back to %s", name, DEFAULT_LEVEL)
        level = logging.getLevelName(DEFAULT_LEVEL)
    return level


def setup_logging(config=None):
    """
    Configure logging for the blocklister application.

    The level applies to blocklister's own loggers only; the root logger and
    noisy third-party libraries stay at WARNING so that raising the level to
    DEBUG does not flood the output.
    """
    level = resolve_level(config)
    logging.basicConfig(level=logging.WARNING, format=LOG_FORMAT)
    logging.getLogger("blocklister").setLevel(level)
    for name in NOISY_LOGGERS:
        logging.getLogger(name).setLevel(logging.WARNING)
    return level
