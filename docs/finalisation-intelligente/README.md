# Finalisation « Workspace intelligent » : livrables

Base : `fatima-ezzahra-kasraoui/ai_pfs` `main` @ `b2caa5f`. Branche : `feat/agentshield-final-intelligent-workspace` (fork `lakbita-khadija/ai_pfs`).

| Document | Contenu |
|---|---|
| [01-audit-matrice-plan-limites.md](01-audit-matrice-plan-limites.md) | Audit, matrice exigence → état (fait / partiel / non commencé) → preuve, plan, limites |
| [02-changelog-et-api.md](02-changelog-et-api.md) | Changelog et API (publique, Workspace, interne) |
| [03-tests-et-non-regression.md](03-tests-et-non-regression.md) | Résultats des tests (exécutés / simulés / non exécutés / locaux) et non-régression |
| [04-guide-powershell-et-configuration.md](04-guide-powershell-et-configuration.md) | Installation sous Windows, application du patch, configuration, dépannage |
| [05-campagne-manuelle-et-soutenance.md](05-campagne-manuelle-et-soutenance.md) | Campagne manuelle, scénario de soutenance, scénario malveillant |

Patch cumulatif : `git format-patch b2caa5f..HEAD --stdout > AgentShield_finalisation_intelligente.patch`. Il est vérifié avec `git apply --check` sur un arbre propre à `b2caa5f`. Il ne contient ni secret, ni modèle, ni cache.
