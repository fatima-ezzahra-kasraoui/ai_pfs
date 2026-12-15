package ma.agentshield.approvals;

import java.util.Map;

/** Libelles lisibles des outils pour les notifications (jamais un parametre de l'action). */
public final class ToolLabels {

    private static final Map<String, String> LABELS = Map.ofEntries(
            Map.entry("send_email", "envoi d'un e-mail"), Map.entry("reply_email", "reponse a un e-mail"),
            Map.entry("forward_email", "transfert d'un e-mail"), Map.entry("create_draft", "creation d'un brouillon Gmail"),
            Map.entry("create_calendar_event", "creation d'une reunion"), Map.entry("share_drive_file", "partage d'un fichier Drive"),
            Map.entry("upload_drive_file", "creation d'un fichier Drive"), Map.entry("upload_attachment_to_drive", "importation d'un document dans Drive"),
            Map.entry("save_attachment_to_drive", "enregistrement d'une piece jointe dans Drive"), Map.entry("label_email", "ajout d'un libelle"),
            Map.entry("archive_email", "archivage d'un e-mail"), Map.entry("delete_file", "suppression d'un fichier"),
            Map.entry("reply_all_email", "reponse a tous"), Map.entry("mark_email_read", "changement de l'etat lu / non lu"),
            Map.entry("remove_email_label", "retrait d'un libelle"));

    private ToolLabels() {
    }

    public static String label(String tool) {
        return LABELS.getOrDefault(tool, tool == null ? "action" : tool);
    }
}
