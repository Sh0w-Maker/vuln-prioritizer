"""Proveedores OpenAI-compatibles (OpenAI, DeepSeek, Gemini).

Todos hablan el API ``/v1/chat/completions`` (Google lo expone en modo
compatible con OpenAI para las keys de AI Studio), así que una sola
implementación cubre varios proveedores.
"""
from __future__ import annotations

import time

import requests

from backend.llm_providers.base import LLMError, LLMProvider

# URL completa del endpoint chat/completions por proveedor.
CHAT_URLS: dict[str, str] = {
    "openai": "https://api.openai.com/v1/chat/completions",
    "deepseek": "https://api.deepseek.com/v1/chat/completions",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
}

# Proveedores que rechazan el parámetro response_format json_object.
NO_JSON_MODE = {"gemini"}

TIMEOUT = (10, 120)

# Códigos de saturación temporal: reintentar con pausa corta.
CODIGOS_REINTENTO = (429, 503, 529)
ESPERAS_REINTENTO = (2.0, 3.0)


class OpenAICompatibleProvider(LLMProvider):
    """Cliente para cualquier API compatible con OpenAI Chat Completions."""

    def __init__(self, nombre: str) -> None:
        self.nombre = nombre
        self.url = CHAT_URLS[nombre]

    def generar(
        self,
        system: str,
        user: str,
        api_key: str | None,
        modelo: str,
        json_mode: bool = False,
    ) -> str:
        headers = {"content-type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        body: dict = {
            "model": modelo,
            "temperature": 0.2,
            "max_tokens": 4096,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        if json_mode and self.nombre not in NO_JSON_MODE:
            body["response_format"] = {"type": "json_object"}

        for intento in range(3):
            try:
                resp = requests.post(self.url, json=body, headers=headers, timeout=TIMEOUT)
            except requests.RequestException as exc:
                if intento < 2:
                    time.sleep(ESPERAS_REINTENTO[intento])
                    continue
                raise LLMError(f"error de red hacia {self.nombre}: {exc}") from exc
            if resp.status_code in CODIGOS_REINTENTO and intento < 2:
                # Saturación temporal del proveedor: reintentar.
                time.sleep(ESPERAS_REINTENTO[intento])
                continue
            if resp.status_code != 200:
                detalle = resp.text[:300]
                raise LLMError(f"{self.nombre} respondió HTTP {resp.status_code}: {detalle}")
            try:
                datos = resp.json()
                return datos["choices"][0]["message"]["content"]
            except (ValueError, KeyError, IndexError, TypeError) as exc:
                raise LLMError(f"respuesta inesperada de {self.nombre}") from exc
        raise LLMError(f"{self.nombre}: sin respuesta tras los reintentos")
