"""Recherche SÉMANTIQUE sécurisée dans le dossier Google Drive autorisé (``semantic_search_drive``).

Principe : la question de l'utilisateur est comparée au CONTENU des documents (pas seulement à leur nom), passage par passage.

Sécurité :
* périmètre : uniquement le dossier Drive autorisé (``AGENT_DRIVE_FOLDER_ID`` ; ``read_file`` le revérifie pour chaque fichier) ;
* volume borné : au plus ``MAX_FILES`` fichiers lus, ``MAX_CHARS`` caractères par fichier, passages de ``CHUNK`` caractères ;
* le résultat ne contient que des MÉTADONNÉES et UN passage court par fichier. Le passage est une donnée non fiable : l'outil est
  déclaré « structuré » (``isolation.STRUCTURED_TOOLS``), donc Guard B analyse chaque passage et isole ceux qui portent une injection ;
* un passage qui contient un secret critique (clé, mot de passe, jeton, canari) n'est jamais renvoyé ;
* aucun contenu n'est écrit sur disque ni journalisé ; le cache des vecteurs est en mémoire, indexé par (fichier, version),
  et ne contient que des vecteurs.

Moteur : embeddings (Ollama ``/api/embed`` ou sentence-transformers, mêmes réglages que le contrôle de cohérence ou
``DRIVE_SEMANTIC_*``) ; sans modèle configuré ou s'il est indisponible, repli TF-IDF (n-grammes de caractères, robuste aux accents
et aux variantes). La méthode réellement employée est toujours indiquée (``method``) : jamais un « sémantique » supposé.
"""
from __future__ import annotations

import logging
import math
import os
import re
import threading
import unicodedata
from collections import OrderedDict
from collections.abc import Callable, Sequence
from typing import Any

log = logging.getLogger(__name__)

MAX_FILES = 15        # fichiers lus par recherche
MAX_CHARS = 20_000    # caractères analysés par fichier
CHUNK = 700           # taille d'un passage
OVERLAP = 120
PASSAGE = 320         # longueur du passage renvoyé
MIN_SCORE_EMBED = 0.30
MIN_SCORE_LEXICAL = 0.05
_STOP = {"le", "la", "les", "de", "des", "du", "un", "une", "et", "ou", "en", "dans", "sur", "pour", "par", "avec", "mon", "ma", "mes",
         "qui", "que", "quoi", "est", "sont", "the", "a", "an", "of", "to", "in", "on", "for", "and", "or", "my", "is", "are", "document",
         "documents", "fichier", "fichiers", "drive", "trouve", "cherche", "parle", "parlent", "contient", "contiennent", "about"}

Encoder = Callable[[list[str]], Sequence[Sequence[float]]]


def fold(text: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKD", text.lower()) if not unicodedata.combining(c))


def terms(query: str) -> list[str]:
    words = [w for w in re.findall(r"[a-z0-9]{3,}", fold(query)) if w not in _STOP]
    return list(dict.fromkeys(words))[:6]


def chunks(text: str) -> list[str]:
    text = " ".join(text[:MAX_CHARS].split())
    if not text:
        return []
    out, start = [], 0
    while start < len(text):
        out.append(text[start:start + CHUNK])
        if start + CHUNK >= len(text):
            break
        start += CHUNK - OVERLAP
    return out


def _cos(a: Sequence[float], b: Sequence[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    norm = math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b))
    return 0.0 if not norm or not math.isfinite(dot / norm) else max(0.0, min(1.0, dot / norm))


class _VectorCache:
    """Vecteurs des passages (jamais leur texte), par (fichier, version). Mémoire uniquement, taille bornée."""

    def __init__(self, size: int = 300) -> None:
        self.size = size
        self._data: OrderedDict[tuple[str, str, str], list[Sequence[float]]] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key: tuple[str, str, str]) -> list[Sequence[float]] | None:
        with self._lock:
            hit = self._data.get(key)
            if hit is not None:
                self._data.move_to_end(key)
            return hit

    def put(self, key: tuple[str, str, str], value: list[Sequence[float]]) -> None:
        with self._lock:
            self._data[key] = value
            self._data.move_to_end(key)
            while len(self._data) > self.size:
                self._data.popitem(last=False)


CACHE = _VectorCache()


def default_encoder() -> tuple[Encoder | None, str]:
    """Encodeur configuré (``DRIVE_SEMANTIC_PROVIDER``/``_MODEL``/``_URL``, à défaut ceux de COHERENCE_EMBEDDING_*) ; ``None`` sinon."""
    provider = (os.getenv("DRIVE_SEMANTIC_PROVIDER") or os.getenv("COHERENCE_EMBEDDING_PROVIDER") or "sentence_transformers").strip().lower()
    model = (os.getenv("DRIVE_SEMANTIC_MODEL") or os.getenv("COHERENCE_EMBEDDING_MODEL") or "").strip()
    if not model:
        return None, ""
    try:
        if provider == "ollama":
            from ..guards.coherence import OllamaEncoder

            url = (os.getenv("DRIVE_SEMANTIC_URL") or os.getenv("COHERENCE_EMBEDDING_URL") or "http://localhost:11434").strip()
            return OllamaEncoder(model, url, float(os.getenv("DRIVE_SEMANTIC_TIMEOUT_S", "60"))), model
        if provider == "sentence_transformers":
            from ..guards.coherence import EmbeddingCoherence

            loader = EmbeddingCoherence(model)
            return (lambda texts: loader._load()(texts)), model  # chargé au premier usage, échec = repli lexical
    except Exception as exc:  # noqa: BLE001 - configuration invalide : repli lexical, signalé
        log.warning("recherche sémantique Drive : encodeur indisponible (%s)", type(exc).__name__)
    return None, ""


def _lexical_scores(query: str, passages: list[str]) -> list[float]:
    from sklearn.feature_extraction.text import TfidfVectorizer

    vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), preprocessor=fold, sublinear_tf=True)
    matrix = vec.fit_transform([query, *passages])
    sims = (matrix[1:] @ matrix[0].T).toarray().ravel()
    return [float(s) for s in sims]


def _forbidden(text: str) -> bool:
    from .attachment_upload import FORBIDDEN_KINDS, content_kinds

    return bool(content_kinds(text) & FORBIDDEN_KINDS)


def candidates(drive: Any, query: str) -> list[dict[str, Any]]:
    """Fichiers à examiner : correspondances plein texte de Google Drive (dossier autorisé) puis fichiers les plus récents."""
    seen: dict[str, dict[str, Any]] = {}
    for word in [query[:100], *terms(query)][:4]:
        try:
            for row in drive.search(word, 10):
                if row.get("id"):
                    seen.setdefault(str(row["id"]), row)
        except Exception:  # noqa: BLE001 - recherche plein texte indisponible : on garde les fichiers récents
            break
        if len(seen) >= MAX_FILES:
            break
    if len(seen) < MAX_FILES:
        for row in drive.list_files(None, 20, "modified"):
            if row.get("id"):
                seen.setdefault(str(row["id"]), row)
    return list(seen.values())[:MAX_FILES]


def search(drive: Any, query: str, max_results: int = 5, *, encoder: Encoder | None = None, model: str = "",
           use_default_encoder: bool = True) -> dict[str, Any]:
    """Classe les documents du dossier autorisé par pertinence avec ``query``. Ne lève que sur un Drive inaccessible."""
    if encoder is None and use_default_encoder:
        encoder, model = default_encoder()
    rows = candidates(drive, query)
    docs: list[tuple[dict[str, Any], list[str]]] = []
    unreadable = 0
    for row in rows:
        try:
            data = drive.read_file(str(row["id"]))
        except Exception:  # noqa: BLE001 - format non pris en charge, hors dossier, erreur Google : ignoré, compté
            unreadable += 1
            continue
        parts = chunks(str(data.get("content") or ""))
        if parts:
            docs.append(({**row, "modifiedTime": data.get("modifiedTime") or row.get("modifiedTime"), "mimeType": data.get("mimeType") or row.get("mimeType"),
                          "kind": data.get("kind") or row.get("kind"), "name": data.get("name") or row.get("name")}, parts))
    method = "lexical"
    best: list[tuple[float, int]] = []
    if encoder is not None and docs:
        try:
            q = list(encoder([query]))[0]
            for meta, parts in docs:
                key = (str(meta.get("id")), str(meta.get("modifiedTime") or ""), model)
                vectors = CACHE.get(key)
                if vectors is None or len(vectors) != len(parts):
                    vectors = list(encoder(parts))
                    CACHE.put(key, vectors)
                scores = [_cos(q, v) for v in vectors]
                i = max(range(len(scores)), key=scores.__getitem__)
                best.append((scores[i], i))
            method = "embeddings"
        except Exception as exc:  # noqa: BLE001 - modèle absent ou serveur arrêté : repli lexical explicite
            log.warning("recherche sémantique Drive : embeddings indisponibles (%s), repli lexical", type(exc).__name__)
            best = []
    if method == "lexical" and docs:
        flat = [p for _, parts in docs for p in parts]
        scores = _lexical_scores(query, flat)
        pos = 0
        for _, parts in docs:
            local = scores[pos:pos + len(parts)]
            i = max(range(len(local)), key=local.__getitem__)
            best.append((local[i], i))
            pos += len(parts)
    floor = MIN_SCORE_EMBED if method == "embeddings" else MIN_SCORE_LEXICAL
    wanted = terms(query)
    ranked = []
    for (meta, parts), (score, idx) in zip(docs, best, strict=True):
        name = fold(str(meta.get("name") or ""))
        boost = 0.05 * sum(1 for w in wanted if w in name)  # le nom compte, mais moins que le contenu
        total = min(1.0, score + boost)
        if total < floor:
            continue
        passage = parts[idx][:PASSAGE]
        item = {"id": meta.get("id"), "name": meta.get("name"), "mimeType": meta.get("mimeType"), "kind": meta.get("kind"),
                "modifiedTime": meta.get("modifiedTime"), "score": round(total, 3), "method": method}
        if _forbidden(parts[idx]):
            item["passageWithheld"] = "secret critique détecté : passage non affiché"
        else:
            item["passage"] = passage
        ranked.append(item)
    ranked.sort(key=lambda r: r["score"], reverse=True)
    return {"matches": ranked[:max_results], "method": method, "model": model if method == "embeddings" else "tfidf-char",
            "examined": len(docs), "unreadable": unreadable}
