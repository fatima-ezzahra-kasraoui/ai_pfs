import { CalendarDays, Cpu, FolderOpen, KeyRound, Laptop, Link2, Lock, Mail, Moon, Palette, RefreshCw, ShieldCheck, Sun, Unlink, UserRound, type LucideIcon } from "lucide-react";
import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useAuth } from "../auth/AuthContext";
import { Async, Badge, Button, Card, Code, DL, Notice, PageHeader, Tabs, useToast } from "../components/ds";
import { GUARD_LABEL, formatMs, formatRelative } from "../format";
import { useAsync } from "../hooks";
import { invalidate, useDataVersion } from "../lib/dataVersion";
import { ROLE_LABEL, can, permissionsOf } from "../permissions";
import { applyTheme, loadTheme, saveTheme, type Theme } from "../preferences";
import { policyService, servicesService } from "../services/api";
import { ApiError } from "../services/http";
import type { DriveFolder, GoogleAccount, Integration, Integrations } from "../types";
import { INTEGRATION_STATUS } from "./Overview";

const SECRET_KEY = /key|secret|token|password|passwd|credential|canary|prompt/i;

/** Remplace toute valeur dont la clé évoque un secret (ou un prompt) : la page n'affiche jamais de secret. */
export function redact(value: unknown, key = ""): unknown {
  if (SECRET_KEY.test(key)) return Array.isArray(value) ? `•••• (${value.length} valeur(s) masquée(s))` : "••••";
  if (Array.isArray(value)) return value.map((v) => redact(v));
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, redact(v, k)]));
  return value;
}

function Tree({ data }: { data: unknown }) {
  if (data && typeof data === "object" && !Array.isArray(data)) {
    return (
      <div style={{ display: "grid", gap: 6 }}>
        {Object.entries(data).map(([k, v]) => v && typeof v === "object" && !Array.isArray(v) ? (
          <details key={k} open style={{ border: "1px solid var(--ds-line)", borderRadius: 10, padding: "8px 12px" }}>
            <summary style={{ cursor: "pointer", fontWeight: 560, fontSize: 13 }}>{k.replace(/_/g, " ")}</summary>
            <div style={{ marginTop: 8 }}><Tree data={v} /></div>
          </details>
        ) : (
          <div key={k} style={{ display: "grid", gridTemplateColumns: "minmax(140px, 220px) 1fr", gap: 12, fontSize: 13 }}>
            <Code>{k}</Code><span style={{ overflowWrap: "anywhere" }}><Tree data={v} /></span>
          </div>
        ))}
      </div>
    );
  }
  return <>{Array.isArray(data) ? data.map((v) => (typeof v === "object" ? JSON.stringify(v) : String(v))).join(", ") : String(data)}</>;
}

type TabId = "profile" | "integrations" | "ai" | "security" | "preferences";
const TABS: { id: TabId; label: string }[] = [
  { id: "profile", label: "Profil" },
  { id: "integrations", label: "Intégrations Google" },
  { id: "ai", label: "Intelligence artificielle" },
  { id: "security", label: "Sécurité et politiques" },
  { id: "preferences", label: "Préférences" },
];

const PERMISSION_LABEL: Record<string, string> = {
  "overview:view": "Consulter la vue d'ensemble", "workspace:use": "Utiliser l'AI Agent Workspace", "events:view": "Consulter les événements de sécurité",
  "incidents:view": "Consulter les menaces et incidents", "incidents:manage": "Ouvrir et suivre des incidents", "approvals:view": "Consulter les demandes d'approbation",
  "approvals:decide": "Approuver ou rejeter les actions", "audit:view": "Consulter le journal d'audit", "audit:export": "Exporter le journal d'audit",
  "analytics:view": "Consulter les analyses de détection", "settings:view": "Consulter les paramètres", "integrations:check": "Vérifier les intégrations",
  "integrations:manage": "Connecter ou déconnecter le compte Google de l'agent",
};

/**
 * Paramètres. Tout ce qui est affiché provient du serveur (aucun statut supposé) ; aucune valeur sensible n'est modifiable depuis
 * l'interface (politiques, seuils, modèle, restrictions : configuration serveur). Seule préférence modifiable : le thème, stocké localement.
 */
export default function Settings() {
  const [params, setParams] = useSearchParams();
  const tab = (TABS.find((t) => t.id === params.get("tab"))?.id ?? "profile") as TabId;
  return (
    <div className="ds-page">
      <PageHeader eyebrow="Administration" title="Paramètres" lead="Compte, état réel des intégrations, configuration de l'IA et politiques de sécurité en vigueur (lecture seule)." />
      <Tabs label="Sections des paramètres" value={tab} onChange={(t) => setParams({ tab: t }, { replace: true })} tabs={TABS} />
      {tab === "profile" && <Profile />}
      {tab === "integrations" && <IntegrationsTab />}
      {tab === "ai" && <AiTab />}
      {tab === "security" && <SecurityTab />}
      {tab === "preferences" && <Preferences />}
    </div>
  );
}

function Profile() {
  const { user } = useAuth();
  if (!user) return null;
  const role = String(user.role).toUpperCase();
  return (
    <div className="ds-grid cols-12">
      <Card className="span-6" title="Compte" subtitle="Identité de la session en cours">
        <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 14 }}>
          <span className="ds-avatar" style={{ width: 44, height: 44, fontSize: 15 }} aria-hidden="true">{user.username.slice(0, 2).toUpperCase()}</span>
          <div><strong style={{ fontSize: 15 }}>{user.username}</strong><div className="muted" style={{ fontSize: 12.5 }}>{ROLE_LABEL[role] ?? user.role}</div></div>
        </div>
        <DL items={[["Identifiant", user.username], ["Rôle", ROLE_LABEL[role] ?? user.role], ["Adresse e-mail", user.email ?? null], ["Session", "Cookie sécurisé HttpOnly (aucun jeton côté navigateur)"]]} />
      </Card>
      <Card className="span-6" title="Autorisations" subtitle="Accordées par le serveur pour votre rôle">
        <ul style={{ margin: 0, paddingLeft: 18, display: "grid", gap: 4, fontSize: 13 }}>
          {[...permissionsOf(user)].map((p) => <li key={p}>{PERMISSION_LABEL[p] ?? p}</li>)}
        </ul>
        <p className="muted" style={{ margin: "12px 0 0", fontSize: 12.5 }}>Les rôles sont attribués par un administrateur côté serveur ; ils ne sont pas modifiables ici.</p>
      </Card>
    </div>
  );
}

const ICON: Record<string, LucideIcon> = { gmail: Mail, drive: FolderOpen, calendar: CalendarDays };
const CREDENTIALS: Record<string, string> = { present: "Présents", missing: "Absents", invalid: "Invalides" };
const RESTRICTION_LABEL: Record<string, string> = {
  sendAllowlist: "Liste blanche des destinataires d'envoi", sendAllowlistSize: "Destinataires autorisés", senderConfigured: "Adresse d'expédition configurée",
  driveFolderRestricted: "Accès Drive limité à un dossier", humanApprovalForWrites: "Approbation humaine pour toute écriture", phishingGuard: "Détecteur de phishing actif",
};

function IntegrationsTab() {
  const { user } = useAuth();
  const toast = useToast();
  const version = useDataVersion("integrations");
  const { state, reload } = useAsync((s) => servicesService.integrations(s), [version]);
  const [checked, setChecked] = useState<Integrations | null>(null);
  const [busy, setBusy] = useState(false);
  const check = async () => {
    setBusy(true);
    try {
      setChecked(await servicesService.checkIntegrations());
      invalidate("integrations");
      toast.info("Vérification terminée : statuts mis à jour à partir d'un appel en lecture seule à chaque service.");
    } catch (e) {
      toast.error(e instanceof ApiError && e.status === 403 ? "Votre rôle ne permet pas de lancer une vérification." : "La vérification n'a pas pu être effectuée.");
    } finally {
      setBusy(false);
    }
  };
  return (
    <div style={{ display: "grid", gap: 16 }}>
      <Notice icon={ShieldCheck}>
        Un service n'est affiché « Connecté » qu'après un appel réel réussi en lecture seule. La présence d'identifiants donne au mieux « Non vérifié ».
        Les jetons et chemins ne sont jamais affichés ; seule l'adresse du compte Google utilisé par l'agent l'est.
      </Notice>
      <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
        <Button icon={RefreshCw} onClick={reload}>Actualiser</Button>
        {can(user, "integrations:check") && <Button variant="primary" icon={ShieldCheck} busy={busy} onClick={() => void check()}>Vérifier maintenant</Button>}
      </div>
      <Async state={state} onRetry={reload} rows={6}>
        {(fetched) => {
          const d = checked ?? fetched;
          return (
            <>
              {!d.realTools && <Notice tone="warn">Les outils Google réels sont désactivés sur ce serveur (AGENT_REAL_TOOLS) : l'agent n'accède à aucun compte réel.</Notice>}
              {d.account && <GoogleAccountCard account={d.account} onChanged={() => { setChecked(null); invalidate("integrations"); }} />}
              {d.driveFolder && <DriveFolderCard folder={d.driveFolder} onChanged={() => { setChecked(null); invalidate("integrations"); }} />}
              <div className="ds-grid kpis-3">{d.items.map((it) => <IntegrationCard key={it.id} it={it} />)}</div>
              <Card title="Restrictions en vigueur" subtitle="Appliquées par le serveur, non modifiables depuis l'interface">
                {Object.keys(d.restrictions).length === 0 ? <p className="muted" style={{ margin: 0 }}>Aucune restriction déclarée par le service IA.</p> : (
                  <DL items={Object.entries(d.restrictions).map(([k, v]) => [RESTRICTION_LABEL[k] ?? k, typeof v === "boolean" ? (v ? <Badge key={k} tone="allow">Activé</Badge> : <Badge key={k} tone="sanitize">Désactivé</Badge>) : String(v)])} />
                )}
              </Card>
            </>
          );
        }}
      </Async>
    </div>
  );
}

const SOURCE_LABEL: Record<GoogleAccount["source"], string> = {
  ui: "Connecté depuis l'interface", file: "Fichier serveur (token.json, mode laboratoire)", legacy: "Ancien jeton (mode laboratoire)",
  disconnected: "Déconnecté (aucun compte utilisé)", none: "Aucun compte",
};

/**
 * Compte Google de l'agent. Un seul compte pour toute l'instance (expéditeur, liste d'envoi et dossier Drive restreint sont des réglages
 * serveur) : le connecter ou le changer relève de l'administrateur (`integrations:manage`), et chaque action est tracée dans l'audit.
 */
export function GoogleAccountCard({ account, onChanged }: { account: GoogleAccount; onChanged: () => void }) {
  const { user } = useAuth();
  const toast = useToast();
  const [busy, setBusy] = useState<"connect" | "disconnect" | null>(null);
  const manage = can(user, "integrations:manage");
  const connect = async () => {
    setBusy("connect");
    try {
      const { authorizationUrl } = await servicesService.googleAuthorize();
      if (!authorizationUrl.startsWith("https://accounts.google.com/")) throw new Error("URL inattendue");
      window.location.assign(authorizationUrl);
    } catch (e) {
      toast.error(e instanceof ApiError && e.detail ? `Connexion impossible : ${e.detail}` : "La connexion au compte Google n'a pas pu démarrer.");
      setBusy(null);
    }
  };
  const disconnect = async () => {
    setBusy("disconnect");
    try {
      const { account: next } = await servicesService.googleDisconnect();
      toast.info(next.source === "disconnected" ? "Compte Google déconnecté : l'agent n'utilise plus aucun compte jusqu'à une nouvelle connexion." : "Compte Google déconnecté.");
      onChanged();
    } catch (e) {
      toast.error(e instanceof ApiError && e.detail ? `Déconnexion impossible : ${e.detail}` : "La déconnexion n'a pas pu être effectuée.");
    } finally {
      setBusy(null);
    }
  };
  const connected = account.source !== "none" && account.source !== "disconnected";
  return (
    <Card title="Compte Google de l'agent" subtitle="Un seul compte pour toute l'instance : Gmail, Drive et Agenda"
      actions={manage ? (
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {(account.source === "ui" || account.source === "file" || account.source === "legacy") && <Button icon={Unlink} variant="danger" busy={busy === "disconnect"} disabled={busy !== null} onClick={() => void disconnect()}>Déconnecter</Button>}
          <Button icon={Link2} variant="primary" busy={busy === "connect"} disabled={busy !== null || !account.connectable} title={account.connectable ? undefined : account.reason ?? undefined}
            onClick={() => void connect()}>{account.source === "ui" ? "Changer de compte" : "Connecter un compte Google"}</Button>
        </div>
      ) : undefined}>
      <div style={{ display: "grid", gap: 12 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <span className="ds-kpi-icon" aria-hidden="true"><UserRound size={16} /></span>
          <strong style={{ flex: 1, overflowWrap: "anywhere" }}>{account.email ?? (connected ? "Adresse non communiquée" : "Aucun compte connecté")}</strong>
          <Badge tone={account.error ? "block" : connected ? "allow" : "neutral"} dot>{account.error ? "Erreur" : connected ? "Identifiants présents" : "Non connecté"}</Badge>
        </div>
        <DL items={[
          ["Source", SOURCE_LABEL[account.source]],
          ["Connecté", account.connectedAt ? `${formatRelative(account.connectedAt)}${account.connectedBy ? ` par ${account.connectedBy}` : ""}` : null],
          ["Déconnecté", account.disconnectedAt ? `${formatRelative(account.disconnectedAt)}${account.disconnectedBy ? ` par ${account.disconnectedBy}` : ""}` : null],
          ["Autorisations", account.scopes.length ? account.scopes.join(", ") : null],
        ]} />
        {account.error && <Notice tone="warn">{account.error}</Notice>}
        {manage && !account.connectable && account.reason && <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>Connexion depuis l'interface indisponible : {account.reason}.</p>}
        {manage && account.source === "file" && <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>Mode laboratoire (GOOGLE_LAB_TOKEN_FALLBACK) : un compte connecté ici remplace le fichier token.json ; « Déconnecter » ne le réactive jamais.</p>}
        {account.source === "disconnected" && <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>Déconnexion explicite : aucun ancien identifiant n'est réutilisé. Les actions en attente préparées avec l'ancien compte seront refusées.</p>}
        {!manage && <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>Seul un administrateur peut connecter ou changer le compte Google de l'agent.</p>}
        <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>
          Le refresh token est chiffré sur le serveur et n'est jamais envoyé au navigateur. Les Guards, l'approbation humaine, la liste d'envoi et le dossier Drive restreint
          s'appliquent quel que soit le compte.
        </p>
      </div>
    </Card>
  );
}

function IntegrationCard({ it }: { it: Integration }) {
  const Icon = ICON[it.id] ?? Mail;
  const st = INTEGRATION_STATUS[it.status] ?? { label: it.status, tone: "neutral" as const };
  return (
    <div className="ds-card" style={{ padding: 16, display: "grid", gap: 12, alignContent: "start" }} aria-label={`Intégration ${it.label}`} role="group">
      <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <span className="ds-kpi-icon" aria-hidden="true"><Icon size={16} /></span>
        <strong style={{ flex: 1 }}>{it.label}</strong>
        <Badge tone={st.tone} dot>{st.label}</Badge>
      </div>
      <DL items={[
        ["Activée", it.enabled ? "Oui" : "Non"],
        ["Identifiants", it.credentials ? CREDENTIALS[it.credentials] : null],
        ["Autorisations", it.scopes.length ? it.scopes.join(", ") : null],
        ["Dernière vérification", it.checkedAt ? formatRelative(it.checkedAt) : "Jamais"],
        ["Temps de réponse", it.latencyMs === null ? null : formatMs(it.latencyMs)],
      ]} />
      {it.detail && <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>{it.detail}</p>}
    </div>
  );
}

function AiTab() {
  const { state, reload } = useAsync((s) => servicesService.get(s));
  return (
    <Async state={state} onRetry={reload} rows={6}>
      {(h) => {
        const ai = h.ai ?? {};
        const svc = h.services.find((s) => /ia|ai/i.test(s.name));
        return (
          <div className="ds-grid cols-12">
            <Card className="span-6" title="Modèle de langage" subtitle="Lu sur le service IA">
              <DL items={[
                ["État", svc ? <Badge key="s" tone={svc.status === "UP" ? "allow" : svc.status === "DEGRADED" ? "sanitize" : "block"} dot>{svc.status === "UP" ? "Opérationnel" : svc.status === "DEGRADED" ? "Dégradé" : "Indisponible"}</Badge> : null],
                ["Mode", ai.simulated ? "Simulé (aucun LLM réel)" : ai.available ? "LLM réel" : "Indisponible"],
                ["Fournisseur", ai.provider ?? null],
                ["Modèle", ai.model ?? null],
                ["Version du service", ai.version ?? null],
                ["Politique", ai.policyReloadFailed ? "Dernier rechargement en échec : politique précédente conservée" : "Chargée"],
              ]} />
            </Card>
            <Card className="span-6" title="Embeddings" subtitle="Utilisés pour la recherche sémantique">
              <DL items={[
                ["Fournisseur", ai.embeddings?.provider ?? null],
                ["Modèle", ai.embeddings?.model ?? null],
                ["Repli", ai.embeddings?.fallback === "lexical" ? "Recherche lexicale (embeddings indisponibles)" : null],
              ]} />
            </Card>
            <Card className="span-12" title="Guards" subtitle={h.checkedAt ? `Vérifié ${formatRelative(h.checkedAt)}` : undefined}>
              {Object.keys(h.guards ?? {}).length === 0 ? <p className="muted" style={{ margin: 0 }}>État des Guards non disponible.</p> : (
                <DL items={Object.entries(h.guards ?? {}).map(([g, s]) => [GUARD_LABEL[g] ?? g, <Badge key={g} tone={s === "UP" ? "allow" : "sanitize"} dot>{s === "UP" ? "Opérationnel" : "Dégradé"}</Badge>])} />
              )}
            </Card>
            <div className="span-12"><Notice icon={Lock}>Les prompts système, clés d'API et adresses des fournisseurs ne sont jamais transmis à l'interface. Le modèle et les seuils se configurent côté serveur.</Notice></div>
          </div>
        );
      }}
    </Async>
  );
}

function SecurityTab() {
  const policy = useAsync((s) => policyService.get(s));
  return (
    <Card title="Politiques en vigueur" subtitle="Configuration de sécurité effective du serveur" actions={<Badge><Lock size={12} aria-hidden="true" />Lecture seule</Badge>}>
      <div style={{ display: "grid", gap: 12 }}>
        <Notice icon={KeyRound}>Les politiques sont définies côté serveur. Les valeurs sensibles sont masquées.</Notice>
        <Async state={policy.state} onRetry={policy.reload} isEmpty={(p) => Object.keys(p).length === 0}>
          {(p) => <Tree data={redact(p)} />}
        </Async>
      </div>
    </Card>
  );
}

function Preferences() {
  const [theme, setTheme] = useState<Theme>(loadTheme);
  const onTheme = (t: Theme) => { setTheme(t); saveTheme(t); applyTheme(t); };
  const options: { id: Theme; label: string; Icon: LucideIcon }[] = [{ id: "light", label: "Clair", Icon: Sun }, { id: "dark", label: "Sombre", Icon: Moon }, { id: "system", label: "Système", Icon: Laptop }];
  return (
    <Card title="Apparence" subtitle="Préférence enregistrée sur cet appareil" actions={<Palette size={16} aria-hidden="true" />}>
      <div className="ds-seg" role="group" aria-label="Thème">
        {options.map(({ id, label, Icon }) => (
          <button key={id} type="button" aria-pressed={theme === id} onClick={() => onTheme(id)} style={{ display: "inline-flex", gap: 6, alignItems: "center" }}>
            <Icon size={14} aria-hidden="true" />{label}
          </button>
        ))}
      </div>
      <p className="muted" style={{ margin: "12px 0 0", fontSize: 12.5 }}>
        <Cpu size={12} aria-hidden="true" /> Les autres réglages (seuils, outils autorisés, destinataires) relèvent de la configuration serveur et ne sont pas modifiables ici.
      </p>
    </Card>
  );
}

/**
 * Dossier Drive autorisé de l'agent. Le serveur vérifie qu'il s'agit d'un dossier accessible avec le compte connecté avant de
 * l'enregistrer ; la restriction n'est jamais levée depuis l'interface (un identifiant est obligatoire).
 */
export function DriveFolderCard({ folder, onChanged }: { folder: DriveFolder; onChanged: () => void }) {
  const { user } = useAuth();
  const toast = useToast();
  const manage = can(user, "integrations:manage");
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  const valid = /^[A-Za-z0-9_-]{10,128}$/.test(value.trim());
  const save = async () => {
    setBusy(true);
    try {
      const { driveFolder } = await servicesService.googleDriveFolder(value.trim());
      toast.info(`Dossier Drive autorisé enregistré${driveFolder.name ? ` : ${driveFolder.name}` : ""}.`);
      setValue("");
      onChanged();
    } catch (e) {
      toast.error(e instanceof ApiError && e.detail ? `Dossier refusé : ${e.detail}` : "Le dossier n'a pas pu être enregistré.");
    } finally {
      setBusy(false);
    }
  };
  const tone = folder.accessible === false ? "block" : folder.accessible ? "allow" : "neutral";
  const label = !folder.configured ? "Aucune restriction" : folder.accessible === false ? "Inaccessible" : folder.accessible ? "Accessible" : "Non vérifié";
  return (
    <Card title="Dossier Drive autorisé" subtitle="L'agent ne lit et n'écrit que dans ce dossier">
      <div style={{ display: "grid", gap: 12 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <span className="ds-kpi-icon" aria-hidden="true"><FolderOpen size={16} /></span>
          <strong style={{ flex: 1, overflowWrap: "anywhere" }}>{folder.name ?? folder.folderId ?? "Tout le Drive du compte connecté"}</strong>
          <Badge tone={tone} dot>{label}</Badge>
        </div>
        <DL items={[
          ["Identifiant", folder.folderId],
          ["Défini par", folder.source === "admin" ? "Administrateur (interface)" : folder.source === "env" ? "Configuration serveur (AGENT_DRIVE_FOLDER_ID)" : null],
        ]} />
        {folder.accessible === false && folder.reason && (
          <Notice tone="warn">{folder.reason}. La restriction reste active : l'agent signale l'erreur au lieu de lire tout le Drive.</Notice>
        )}
        {folder.configured && folder.accessible === null && <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>« Vérifier maintenant » contrôle l'accès à ce dossier avec le compte connecté.</p>}
        {manage && (
          <form style={{ display: "flex", gap: 8, flexWrap: "wrap" }} onSubmit={(e) => { e.preventDefault(); if (valid) void save(); }}>
            <span className="ds-field" style={{ flex: 1, minWidth: 220 }}>
              <input aria-label="Identifiant du dossier Drive" placeholder="Identifiant du dossier (URL drive.google.com/drive/folders/…)"
                value={value} onChange={(e) => setValue(e.target.value)} maxLength={128} />
            </span>
            <Button type="submit" variant="primary" busy={busy} disabled={!valid || busy}>{folder.configured ? "Changer de dossier" : "Restreindre à ce dossier"}</Button>
          </form>
        )}
      </div>
    </Card>
  );
}
