"""Doublure Drive commune : le dossier autorisé « lab » existe et est accessible (métadonnées de dossier renvoyées).

Le connecteur vérifie désormais l'accessibilité du dossier autorisé avant toute liste (un dossier d'un autre compte donnait une
liste VIDE sans erreur). Les doublures des tests existants répondaient la même chose à toute requête : elles sont enveloppées ici.
"""
import httpx

FOLDER_TYPE = "application/vnd.google-apps.folder"


def folder_aware(handler, folder_id="lab", name="Dossier de test"):
    def wrapped(request: httpx.Request):
        if request.url.path == f"/drive/v3/files/{folder_id}" and request.url.params.get("alt") != "media":
            return httpx.Response(200, json={"id": folder_id, "name": name, "mimeType": FOLDER_TYPE, "trashed": False})
        return handler(request)
    return wrapped
