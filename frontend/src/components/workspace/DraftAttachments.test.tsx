import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { DraftAttachments, sizeLabel } from "./DraftAttachments";
import { DraftBlock } from "./DraftBlock";
import type { Composition, DraftAttachment } from "./types";

const CV: DraftAttachment = { file_id: "cvFile000001", name: "CV Sara.pdf", mime_type: "application/pdf", size_bytes: 245_760, sha256: "ab12cd34".padEnd(64, "0"), md5: "c".repeat(32) };
const SLIDES: DraftAttachment = { file_id: "deckFile0001", name: "Soutenance.pptx", mime_type: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
  size_bytes: 1_572_864, sha256: "ef".padEnd(64, "1"), export_from: "application/vnd.google-apps.presentation", version: "42" };
const EMAIL: Composition = { kind: "email", to: "rh@entreprise.ma", subject: "Candidature", body: "Bonjour", version: 2, attachments: [CV] };

describe("Pièces jointes d'un e-mail rédigé", () => {
  it("affiche le fichier réel : nom, format, taille, source et empreinte courte, jamais un lien", () => {
    const { container } = render(<DraftAttachments attachments={[CV, SLIDES]} />);
    expect(screen.getByText("CV Sara.pdf")).toBeInTheDocument();
    expect(screen.getByText(/PDF · 240 Ko · Google Drive/)).toBeInTheDocument();
    expect(screen.getByText(/PowerPoint · 1,5 Mo · export Google Slides/)).toBeInTheDocument();
    expect(screen.getByText("SHA ab12cd34")).toBeInTheDocument();
    expect(container.querySelector("a")).toBeNull();
    expect(screen.queryByRole("button")).toBeNull(); // lecture seule sans gestionnaire
  });

  it("retire et remplace via le serveur ; l'état affiché vient de sa réponse", async () => {
    const user = userEvent.setup();
    const onChange = vi.fn().mockResolvedValue({ status: "removed", composition: { ...EMAIL, attachments: [] } });
    render(<DraftAttachments attachments={[CV]} onChange={onChange} />);
    await user.click(screen.getByRole("button", { name: "Retirer CV Sara.pdf" }));
    expect(onChange).toHaveBeenCalledWith({ kind: "remove", fileId: "cvFile000001" });

    await user.click(screen.getByRole("button", { name: "Remplacer CV Sara.pdf" }));
    await user.type(screen.getByLabelText("Fichier de remplacement"), "CV anglais");
    onChange.mockResolvedValueOnce({ status: "resolved", composition: EMAIL });
    await user.click(screen.getByRole("button", { name: /Rechercher dans Drive/ }));
    expect(onChange).toHaveBeenLastCalledWith({ kind: "add", query: "CV anglais", replaceFileId: "cvFile000001" });
  });

  it("plusieurs fichiers correspondent : l'utilisateur choisit, aucun choix au hasard", async () => {
    const user = userEvent.setup();
    const onChange = vi.fn()
      .mockResolvedValueOnce({ status: "ambiguous", composition: EMAIL, candidates: [{ fileId: "cvFile000001", name: "CV FR.pdf", mimeType: "application/pdf" }, { fileId: "cvFile000002", name: "CV EN.pdf", mimeType: "application/pdf" }] })
      .mockResolvedValueOnce({ status: "resolved", composition: EMAIL });
    render(<DraftAttachments attachments={[]} onChange={onChange} />);
    await user.click(screen.getByRole("button", { name: /Ajouter une pièce jointe/ }));
    await user.type(screen.getByLabelText("Fichier à joindre"), "mon CV");
    await user.click(screen.getByRole("button", { name: /Rechercher dans Drive/ }));
    const group = await screen.findByRole("group", { name: "Plusieurs fichiers correspondent" });
    await user.click(within(group).getByRole("button", { name: /CV EN.pdf/ }));
    expect(onChange).toHaveBeenLastCalledWith({ kind: "add", fileId: "cvFile000002" });
  });

  it("ouvre Drive sans déclencher une jointure", () => {
    const onChange = vi.fn();
    render(<DraftAttachments attachments={[]} onChange={onChange} />);
    expect(screen.getByRole("link", { name: "Ouvrir Google Drive" })).toHaveAttribute("href", "https://drive.google.com/drive/my-drive");
    expect(onChange).not.toHaveBeenCalled();
  });

  it("un refus du serveur est affiché, rien n'est supposé joint", async () => {
    const user = userEvent.setup();
    const { ApiError } = await import("../../services/http");
    const onChange = vi.fn().mockRejectedValue(new ApiError(422, "HTTP 422", "Piece jointe non ajoutee : le document contient un secret critique."));
    render(<DraftAttachments attachments={[]} onChange={onChange} />);
    await user.click(screen.getByRole("button", { name: /Ajouter une pièce jointe/ }));
    await user.type(screen.getByLabelText("Fichier à joindre"), "config");
    await user.click(screen.getByRole("button", { name: /Rechercher dans Drive/ }));
    expect(await screen.findByRole("alert")).toHaveTextContent("secret critique");
  });

  it("dans le bloc de rédaction : statut « introuvable » affiché, liste figée une fois l'e-mail envoyé", () => {
    const { rerender } = render(<DraftBlock composition={{ ...EMAIL, attachments: [], attachmentStatus: { status: "not_found" } }} onChangeAttachment={vi.fn()} />);
    expect(screen.getByText(/Aucun fichier correspondant/)).toBeInTheDocument();
    rerender(<DraftBlock composition={{ ...EMAIL, send: { status: "SENT", approvalId: "a1" } }} onChangeAttachment={vi.fn()} />);
    expect(screen.getByText("CV Sara.pdf")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Retirer/ })).toBeNull();
  });

  it("formate les tailles", () => {
    expect(sizeLabel(512)).toBe("512 o");
    expect(sizeLabel(2048)).toBe("2 Ko");
  });
});
