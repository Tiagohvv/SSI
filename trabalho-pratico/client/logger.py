import sys

_logs_enabled = False

def set_logs(enable: bool):
    global _logs_enabled
    _logs_enabled = enable

def get_logs() -> bool:
    return _logs_enabled

def debug_print(message: str):
    if _logs_enabled:
        print(message)
