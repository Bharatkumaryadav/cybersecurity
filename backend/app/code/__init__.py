"""Code checker. Code is only ever read and parsed here, never run."""
from .check import LANGUAGES, check

__all__ = ["LANGUAGES", "check"]
