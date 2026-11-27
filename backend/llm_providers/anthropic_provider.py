"""Proveedor LLM: Anthropic (Messages API), vía requests (sin SDK)."""
from __future__ import annotations

import time

import requests

from backend.llm_providers.base import LLMError, LLMProvider

URL = "https://api.anthropic.com/v1/messages"
TIMEOUT = (10, 120)

CODIGOS_REINTENTO = (429, 503, 529)
ESPERAS_REINTENTO = (2.0, 3.0)


class AnthropicProvider(LLMProvider):
    """Cliente del API de Anthropic con la key que llega por request."""

    nombre = "anthropic"

    def generar(
        self,
        system: str,
        user: str,
        api_key: str | None,
        modelo: str,
        json_mode: bool = False,
    ) -> str:
        headers = {
            "x-api-key": api_key or "",
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        body = {
            "model": modelo,
            "max_tokens": 8192,
            "temperature": 0.2,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }

        for intento in range(3):
            try:
                resp = requests.post(URL, json=body, headers=headers, timeout=TIMEOUT)
            except requests.RequestException as exc:
                if intento < 2:
                    time.sleep(ESPERAS_REINTENTO[intento])
                    continue
                raise LLMError(f"error de red hacia Anthropic: {exc}") from exc
            if resp.status_code in CODIGOS_REINTENTO and intento < 2:
                time.sleep(ESPERAS_REINTENTO[intento])
                continue
            if resp.status_code != 200:
                detalle = resp.text[:300]
                raise LLMError(f"Anthropic respondió HTTP {resp.status_code}: {detalle}")
            try:
                datos = resp.json()
                return datos["content"][0]["text"]
            except (ValueError, KeyError, IndexError, TypeError) as exc:
                raise LLMError("respuesta inesperada de Anthropic") from exc
        raise LLMError("Anthropic: sin respuesta tras los reintentos")
