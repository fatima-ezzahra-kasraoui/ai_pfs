"""Keep independent compositions separate from conversational enrichment."""
import re

from .intent import fold


def use_history_for_intent(intent):
    return intent.kind != "compose" or intent.follow_up


def generic_report_draft(request):
    # Only an exact, underspecified French request. Never discard explicit details.
    if not re.fullmatch(r"(?:redige|ecris|prepare) un (?:nouvel? )?(?:e-mail|email|mail|courriel)(?: professionnel)? pour demander (?:un|le) rapport[.! ]*", fold(request)):
        return None
    return ("```redaction\ntype: email\nobjet: Demande de transmission du rapport\n---\n"
            "Bonjour,\n\nJe me permets de vous contacter afin de solliciter la transmission du rapport.\n\n"
            "Je vous remercie par avance pour votre retour.\n\nCordialement,\n```")
