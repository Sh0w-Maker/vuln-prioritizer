"""Registro de proveedores LLM disponibles."""
from __future__ import annotations

from backend.llm_providers.anthropic_provider import AnthropicProvider
from backend.llm_providers.base import LLMError, LLMProvider  # noqa: F401 (re-export)
from backend.llm_providers.openai_compatible import CHAT_URLS, OpenAICompatibleProvider

PROVEEDORES: dict[str, LLMProvider] = {"anthropic": AnthropicProvider()}
PROVEEDORES.update({nombre: OpenAICompatibleProvider(nombre) for nombre in CHAT_URLS})


def obtener_proveedor(nombre: str) -> LLMProvider | None:
    """Devuelve el proveedor registrado o None si no existe."""
    return PROVEEDORES.get(nombre)
