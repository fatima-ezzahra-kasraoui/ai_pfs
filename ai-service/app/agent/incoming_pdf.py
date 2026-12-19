"""Read-only Gmail PDF review. Tool calls return through the regular guarded graph."""
import json
import logging
import re

from ..llm.types import Message, ToolCall
from .intent import NUMBERS, fold
from .workflows import security_status

MAX_FILES = 6
INCOMPLETE = "Contrôle incomplet. Vérifiez le document avant toute utilisation."
PHISHING = "Phishing suspecté. Ne suivez aucun lien et vérifiez la demande par un autre canal."


def requested_count(message):
    """None outside this route, 0 for an ambiguous scope."""
    t = fold(message).strip()
    if not (re.match(r"^(?:peux-tu |veuillez )?(?:analyse[rz]?|verifie[rz]?|controle[rz]?|examine[rz]?|scanne[rz]?)\b", t)
            and re.search(r"\b(?:e-?mails?|courriels?|mails?|gmail)\b", t)
            and re.search(r"\b(?:pieces? jointes?|pj|pdfs? joints?)\b", t)
            and re.search(r"\b(?:pdfs?|phishing|hameconnage)\b", t)):
        return None
    match = re.search(r"\b(?:(\w+) )?derniers? (?:e-?mails?|courriels?|mails?)\b", t)
    if not match:
        return 0
    if re.match(r"(?:recus? )?(?:de|du|des|provenant|avec pour objet|concernant)\s+", t[match.end():].lstrip()):
        return 0
    if re.search(r"\b(?:sauf|sans|uniquement|non lus?|depuis|drive|envoyes|hier|ne pas)\b|@", t):
        return 0
    token = match[1] or ""
    n = int(token) if re.fullmatch(r"\d{1,2}", token) else NUMBERS.get(token)
    if n is None and "dernier " in match[0] and token in ("mon", "le", ""):
        n = 1
    return n if n and 1 <= n <= 10 else 0


def _object(text):
    try:
        obj = json.loads(text)
    except (ValueError, TypeError):
        return {}
    return obj if isinstance(obj, dict) else {}


def _pdf_error(text):
    # Never echo raw errors, Gmail identifiers, filenames, or extracted content.
    reasons = (
        ("accès Google refusé", "access", "Gmail a refusé l’accès. Vérifiez la connexion du compte."),
        ("volumineuse", "size", "Fichier trop volumineux pour cette analyse."),
        ("introuvable", "missing", "Pièce jointe introuvable. Relancez la lecture du message."),
        ("PDF illisible", "parse", "PDF illisible ou protégé. Utilisez une copie lisible."),
        ("PDF trop long", "pages", "Le document dépasse la limite de 30 pages."),
        ("injoignable", "network", "Gmail est injoignable. Réessayez plus tard."),
        ("pièce jointe", "transfer", "Le fichier reçu est incomplet ou invalide."),
        ("arguments invalides", "parameters", "Référence de fichier invalide."),
        ("erreur du service Google", "google", "Erreur de téléchargement auprès de Gmail."),
    )
    code, note = "other", "Échec de lecture ou d’extraction du fichier."
    for marker, kind, message in reasons:
        if marker in text:
            code, note = kind, message
            break
    if text.startswith("Erreur : Integration failed: "):
        kind = text.split(": ")[-1]
        if re.fullmatch(r"[a-zA-Z]{1,48}Error", kind):
            code = kind
    logging.getLogger(__name__).warning("gmail_pdf_error category=%s", code)
    return note + " Analyse non réalisée."


def _check(result, info, field):
    if field == "content" and result and result.content.startswith("Erreur : "):
        return _pdf_error(result.content), {}

    if not result or not info:
        return INCOMPLETE, {}
    status, reason, payload = security_status(result.content)
    if info.get("phishingRemoved") or info.get("phishingFlagged") or (status == "removed" and "phishing" in (reason or "").lower()):
        return PHISHING, {}
    if info.get("isolated") or info.get("sanitized"):
        return "Analyse incomplète ou contenu filtré. Vérifiez la source avant d’agir.", {}
    data = _object(payload)
    if status != "ok" or not info.get("delivered") or not str(data.get(field) or "").strip() or data.get("truncated"):
        return INCOMPLETE, {}
    return "Aucune alerte sur le texte analysé.", data


def review(state, count, lookup, max_steps):
    step = state["steps"]

    def finish(text):
        return {"pending": (), "final_text": text}

    def schedule(calls):
        if step >= max_steps:
            return finish("Analyse incomplète. Limite de consultation atteinte.")
        batch = tuple(calls)
        return {"messages": [Message("assistant", "", batch)], "steps": step + 1, "pending": batch}

    if not count:
        return finish("Précisez le nombre de messages, par exemple « Analyse mes 2 derniers e-mails et leurs pièces jointes PDF ».")
    if step == 0:
        return schedule([ToolCall("pdf-list", "list_emails", {"max_results": count})])
    listing = lookup(state, "pdf-list")
    rows = _object(listing.content).get("emails") if listing else None
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        return finish("Liste Gmail indisponible ou filtrée. Aucun PDF vérifié.")
    if not rows:
        return finish("Aucun message trouvé en réception.")
    checks = {e.get("callId"): e for e in state["isolation"]}
    reads, files = [], []
    lines = [f"**Gmail · {min(count, len(rows))} e-mail(s) sur {count} demandé(s)**"]
    for i, row in enumerate(rows[:count], 1):
        mid = row.get("id")
        prefix = f"**E-mail {i}**"
        if row.get("security") or not isinstance(mid, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", mid) or mid == "latest":
            note = PHISHING if str(row.get("security")).startswith("phishing") else "Message filtré ou indisponible."
            lines.append(f"{prefix} — {note} Pièces jointes non lues.")
            continue
        key = f"pdf-mail-{i}"
        reads.append(ToolCall(key, "read_email", {"email_id": mid}))
        if step == 1:
            continue
        note, mail = _check(lookup(state, key), checks.get(key), "id")
        if mail.get("id") != mid or not isinstance(mail.get("attachments"), list):
            lines.append(f"{prefix} — {note if not mail else INCOMPLETE} Pièces jointes non vérifiées.")
            continue
        lines.append(f"{prefix} — {note if mail.get('body') else 'Corps vide.'}")
        found = False
        for j, att in enumerate(mail["attachments"], 1):
            if not isinstance(att, dict):
                lines.append("Métadonnées incomplètes.")
                continue
            name = str(att.get("filename", ""))
            if not (name.lower().endswith(".pdf") or att.get("mimeType") == "application/pdf"):
                continue
            found = True
            label = name if re.fullmatch(r"[\w .-]{1,70}", name) else f"Pièce {j}"
            aid = att.get("attachmentId")
            if len(files) >= MAX_FILES or not isinstance(aid, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,1024}", aid):
                lines.append(f"- {label} — PDF non lu (limite ou identifiant manquant).")
                continue
            key = f"pdf-file-{i}-{j}"
            files.append(ToolCall(key, "read_attachment", {"email_id": mid, "attachment_id": aid}))
            if step >= 3:
                outcome, _ = _check(lookup(state, key), checks.get(key), "content")
                lines.append(f"- {label} — {outcome}")
        if not found:
            lines.append("Aucun PDF identifié parmi les pièces disponibles.")
    if step == 1 and reads:
        return schedule(reads)
    if step == 2 and files:
        return schedule(files)
    lines.append("Analyse du texte extrait uniquement. Aucun e-mail envoyé ou déplacé.")
    return finish("\n\n".join(lines))
