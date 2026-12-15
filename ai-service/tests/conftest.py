"""Configuration commune des tests."""
from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _legacy_masking(request, monkeypatch):
    """Tests marqués ``legacy_masking`` : ils vérifient la détection au travers du masquage historique (tout masquer dans une
    réponse sans contexte). Ils restent exécutés tels quels, avec la politique historique, quelle que soit ``DLP_CONTEXT_POLICY``.
    Le comportement contextuel des mêmes entrées est vérifié par ``test_dlp_context_equivalence.py`` (détection identique,
    données high/critical toujours masquées)."""
    if request.node.get_closest_marker("legacy_masking"):
        monkeypatch.setenv("DLP_CONTEXT_POLICY", "off")
