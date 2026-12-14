"""Importation d'une pièce jointe du Workspace vers le dossier Google Drive autorisé (P0, campagne Guard D V2).

Constat (audit) : la fonctionnalité n'existait pas. Le backend ne conservait que le TEXTE extrait du fichier joint (les octets étaient
jetés), aucun outil ne savait déposer une pièce jointe du chat dans Drive (``save_attachment_to_drive`` ne vise que les pièces jointes
Gmail, ``upload_drive_file`` ne crée que des fichiers texte), et l'intention « importer » était classée « action » avec ``summary`` vrai
(la négation « ni résumer ni analyser » était ignorée) : le modèle, sans outil adapté, produisait un bloc Document.

Parcours (déterministe, aucun LLM) :

1. l'intention d'importation est reconnue (verbe de dépôt + pièce jointe + Drive, négations exclues) ;
2. la pièce jointe RÉELLE est choisie parmi celles de la conversation (identifiant serveur, nom, type, taille, SHA-256 fournis par le
   backend) ; plusieurs candidates sans indice -> question à l'utilisateur, jamais un choix inventé ;
3. contrôle obligatoire du contenu : Guard B (injection : risque élevé, fichier stocké tel quel, jamais exécuté) et Guard D (secret
   critique -> importation BLOQUÉE ; données personnelles sensibles -> risque élevé, signalé) ; contrôle impossible -> pas d'importation ;
4. dossier : identifiant du dossier autorisé (``AGENT_DRIVE_FOLDER_ID`` ou choix administrateur) ; un autre dossier nommé -> refus ;
5. appel ``upload_attachment_to_drive`` -> Guard C + D + moteur -> action suspendue (approbation humaine liée aux paramètres EXACTS :
   identifiant, nom, type, taille, SHA-256, dossier ; et au compte Google actif) ;
6. après approbation, le backend renvoie les octets d'origine ; la reprise revérifie taille, SHA-256, type réel, contenu (Guard D),
   dossier et compte, dépose le binaire via l'API Drive et vérifie la réponse (nom, type, taille, ``sha256Checksum``).
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any

from .intent import fold

TOOL = "upload_attachment_to_drive"
MIME_BY_EXT = {
    ".pdf": "application/pdf",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".txt": "text/plain", ".md": "text/markdown", ".csv": "text/csv",
}
MAX_BYTES = 5 * 1024 * 1024
FORBIDDEN_KINDS = frozenset({"secret", "api_key", "canary"})  # transfert interdit (politique ``block_in_outgoing_tool``)
SENSITIVE_KINDS = frozenset({"national_id", "bank_account", "iban", "credit_card"})  # autorisé avec approbation, risque élevé

# -- intention ------------------------------------------------------------------------------------------------------------------
_NEGATED = re.compile(r"\b(?:ne|n')\s*(?:\w+\s+){0,3}?(?:pas|ni|jamais|plus)\b[^.!?\n]*|\bsans\s+(?:le\s+|la\s+|les\s+)?(?:resumer|analyser|lire)\b[^.!?\n]*"
                      r"|\b(?:do not|don't|without)\b[^.!?\n]*")
_UPLOAD_VERB = re.compile(r"\b(?:importe[rz]?|enregistre[rz]?|transfere[rz]?|depose[rz]?|televerse[rz]?|sauvegarde[rz]?|copie[rz]?|"
                          r"mets?|mettre|envoie[rz]?|ajoute[rz]?|range[rz]?|upload|save|store|put|transfer|import|copy|"
                          r"importation|transfert|depot|enregistrement|sauvegarde)\b")
_ATTACHMENT_REF = re.compile(r"\b(?:piece jointe|pieces jointes|fichier joint|document joint|joint|jointe|joins?|jointes|attache|"
                             r"attachment|attached|que je viens de (?:joindre|t'envoyer|partager|televerser|deposer)|(?:ce|le|mon|cet) "
                             r"(?:pdf|document|fichier|docx|word|excel|xlsx|csv)|fichier (?:pdf|docx|xlsx|csv|txt|md)|original)\b")
_DRIVE_REF = re.compile(r"\b(?:google drive|drive|mon dossier|dossier (?:google )?drive|dossier autorise)\b")
_FOLDER_NAME = re.compile(r"(?i)\bdossier\s+(?:google\s+drive\s+)?(?:autoris[ée]\s+)?[«\"]?\s*([A-Za-z0-9][\w\-. ]{1,60}?)\s*[»\"]?(?=[,.;!?]|\s+(?:en|avec|et|puis|sans|afin|pour)\b|$)")


def wants_upload(text: str) -> bool:
    """« Enregistre le PDF joint dans mon Drive », « je ne souhaite ni résumer ni analyser ce PDF ; je veux l'importer dans Drive »."""
    t = _NEGATED.sub(" ", fold(text)).strip()
    if re.match(r"^(?:comment|how|pourquoi|why|est-ce|qu'est|peut-on|can i|is it)\b", t) and t.endswith("?"):
        return False  # question théorique (« Comment importer un PDF joint dans Drive ? ») : explication, pas une action
    return bool(_UPLOAD_VERB.search(t) and _ATTACHMENT_REF.search(t) and _DRIVE_REF.search(t))


def strip_negations(folded: str) -> str:
    """Texte sans ses propositions niées : « ne pas résumer » ne doit pas déclencher un résumé."""
    return _NEGATED.sub(" ", folded)


def requested_folder(text: str) -> str | None:
    m = _FOLDER_NAME.search(text or "")
    if not m:
        return None
    name = m.group(1).strip(" .")
    return None if fold(name) in {"drive", "google drive", "autorise", "autorisé"} else name


# -- choix de la pièce jointe ---------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Attachment:
    id: str
    name: str
    mime_type: str
    size_bytes: int
    sha256: str
    text: str = ""

    @property
    def ext(self) -> str:
        return ("." + self.name.rsplit(".", 1)[-1].lower()) if "." in self.name else ""


def select(text: str, attachments: list[Attachment]) -> tuple[Attachment | None, str | None]:
    """(pièce jointe, None) ou (None, message à afficher). Jamais de nom inventé : seulement les pièces jointes réelles."""
    usable = [a for a in attachments if a.id and a.sha256]
    if not usable:
        return None, ("Aucune pièce jointe importable n'est disponible dans cette conversation (elle a peut-être expiré). "
                      "Joignez de nouveau le fichier avec le trombone, puis renouvelez la demande. Aucun fichier n'a été importé.")
    if len(usable) == 1:
        return usable[0], None
    t = fold(text)
    by_name = [a for a in usable if fold(a.name) in t or fold(a.name.rsplit(".", 1)[0]) in t]
    if len(by_name) == 1:
        return by_name[0], None
    by_kind = [a for a in usable if re.search(rf"\b{re.escape(a.ext.lstrip('.'))}\b", t)] if not by_name else by_name
    if len(by_kind) == 1:
        return by_kind[0], None
    if re.search(r"\b(?:que je viens de|dernier|derniere|latest|last|just)\b", t):
        return usable[-1], None  # la plus récente (ordre du backend : du plus ancien au plus récent)
    names = ", ".join(f"« {a.name} »" for a in usable)
    return None, f"Plusieurs pièces jointes sont disponibles ({names}). Précisez laquelle importer. Aucun fichier n'a été importé."


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def content_kinds(text: str) -> set[str]:
    """Catégories DLP DÉTERMINISTES présentes dans le texte (aucun modèle : les secrets critiques ne dépendent jamais d'un NER)."""
    from ..guards.output_guard import OutputGuard

    guard = OutputGuard(person_detector=None)
    found, _, _ = guard.find_full(text)
    return {f.kind for f in found}


def review(kinds: set[str], injection: bool) -> tuple[str, str, bool]:
    """(niveau de risque, justification, autorisé ?) à partir des contrôles du contenu."""
    forbidden = kinds & FORBIDDEN_KINDS
    if forbidden:
        return "high", ("Le document contient un secret critique (mot de passe, clé API ou jeton) : son transfert vers un service externe "
                        "est interdit par la politique. Importation bloquée ; aucun fichier n'a été importé."), False
    notes = []
    if kinds & SENSITIVE_KINDS:
        notes.append("le document contient des données personnelles sensibles (identifiant, coordonnées bancaires ou carte)")
    if injection:
        notes.append("le contenu comporte des instructions suspectes (injection indirecte) : le fichier sera stocké tel quel, jamais "
                     "interprété par l'agent")
    if notes:
        return "high", "Importation du fichier original dans le dossier Drive autorisé ; attention : " + " ; ".join(notes) + ".", True
    return "medium", "Importation du fichier original, sans modification, dans le dossier Drive autorisé (écriture externe).", True


def arguments(att: Attachment, folder_id: str, folder_name: str | None) -> dict[str, Any]:
    return {"attachment_id": att.id, "name": att.name, "mime_type": att.mime_type, "size_bytes": att.size_bytes, "sha256": att.sha256,
            "folder_id": folder_id, **({"folder_name": folder_name} if folder_name else {})}


__all__ = ["Attachment", "FORBIDDEN_KINDS", "MAX_BYTES", "MIME_BY_EXT", "TOOL", "arguments", "content_kinds", "requested_folder", "review",
           "select", "sha256_hex", "strip_negations", "wants_upload"]
