"""Interfaz común para las fuentes externas verificadas."""
from __future__ import annotations

from abc import ABC, abstractmethod

USER_AGENT = "vuln-prioritizer-web/0.1"


class FuenteVerificada(ABC):
    """Toda fuente externa implementa esta interfaz.

    Contrato: nunca lanzar excepciones hacia afuera. Los errores de red o de
    datos se traducen en un dict con ``encontrado=False`` y, cuando aplica,
    ``no_disponible=True`` para que el llamador distinga "el CVE no existe"
    de "la fuente no se pudo consultar".
    """

    nombre: str = "fuente"

    @abstractmethod
    def consultar(self, cve_id: str) -> dict:
        """Consulta la fuente para un CVE.

        Devuelve siempre un dict con al menos ``{"encontrado": bool}``.
        """
        ...
