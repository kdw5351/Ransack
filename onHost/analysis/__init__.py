"""Host analysis entry points and compatibility imports."""
from importlib import import_module


_EXPORTS = {
    "algorithm_findings": "findings",
    "crypto_summary": "key_flow",
    "handle_lifetime": "key_flow",
    "repeated_blocks": "loop",
    "report": "findings",
}


def __getattr__(name):
    """Keep earlier package imports usable without loading the analyser at CLI startup."""
    if name not in _EXPORTS:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module = import_module(f".{_EXPORTS[name]}.{name}", __name__)
    globals()[name] = module
    return module
