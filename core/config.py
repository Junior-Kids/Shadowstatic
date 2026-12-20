"""User data dir (scan history, trusted certs). Override: SHADOWSTATIC_HOME."""
import os


def config_dir():
    return os.environ.get("SHADOWSTATIC_HOME") or os.path.join(os.path.expanduser("~"), ".shadowstatic")
