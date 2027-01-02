"""Pluggable DefenseAdapter protocol and B0–B5 baseline registry."""

from .base import DefenseAdapter
from .registry import DEFENSE_REGISTRY, get_defense, list_defenses, register_defense

__all__ = [
    "DEFENSE_REGISTRY",
    "DefenseAdapter",
    "get_defense",
    "list_defenses",
    "register_defense",
]
