"""Interfaz común para proveedores LLM (Anthropic, OpenAI-compatible, Ollama...)."""
from __future__ import annotations

from abc import ABC, abstractmethod


class LLMError(Exception):
    """Error de comunicación o respuesta inválida del proveedor LLM."""


class LLMProvider(ABC):
    """Todo proveedor LLM implementa esta interfaz."""

    nombre: str = "proveedor"

    @abstractmethod
    def generar(
        self,
        system: str,
        user: str,
        api_key: str | None,
        modelo: str,
        json_mode: bool = False,
    ) -> str:
        """Llama al proveedor y devuelve el texto de la respuesta.

        Lanza ``LLMError`` si el proveedor no responde o responde mal; el
        llamador decide entonces el fallback determinista.
        """
        ...
