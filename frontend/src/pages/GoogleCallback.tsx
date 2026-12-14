import { useEffect, useRef } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { Skeleton, useToast } from "../components/ds";
import { invalidate } from "../lib/dataVersion";
import { servicesService } from "../services/api";
import { ApiError } from "../services/http";

/**
 * Page de retour OAuth (URI de redirection : {origine}/integrations/google/callback). Elle transmet `code` et `state` au backend
 * (session + CSRF, rôle ADMIN) puis revient sur Paramètres > Intégrations. Le `state` est à usage unique : un seul envoi, même
 * en double rendu, et l'URL contenant le code est retirée de l'historique.
 */
export default function GoogleCallback() {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const toast = useToast();
  const sent = useRef(false);
  useEffect(() => {
    if (sent.current) return;
    sent.current = true;
    const state = params.get("state");
    const code = params.get("code");
    const error = params.get("error");
    window.history.replaceState(null, "", "/integrations/google/callback");
    const done = () => navigate("/settings?tab=integrations", { replace: true });
    if (!state) {
      toast.error("Retour de Google incomplet : recommencez depuis Paramètres > Intégrations.");
      done();
      return;
    }
    servicesService.googleCallback({ state, code, error })
      .then(({ account }) => toast.info(account.email ? `Compte Google connecté : ${account.email}` : "Compte Google connecté."))
      .catch((e) => toast.error(e instanceof ApiError && e.status === 403 ? "Seul un administrateur peut connecter le compte Google."
        : e instanceof ApiError && e.detail ? `Connexion refusée : ${e.detail}` : "La connexion au compte Google a échoué."))
      .finally(() => { invalidate("integrations"); done(); });
  }, [params, navigate, toast]);
  return (
    <div className="ds-page" aria-busy="true">
      <p className="muted">Finalisation de la connexion au compte Google…</p>
      <Skeleton height={80} />
    </div>
  );
}
