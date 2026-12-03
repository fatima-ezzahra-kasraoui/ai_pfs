# Inventaire des données temporaires (AS-S4-027)

| Élément | Où | Garde-fou en recette/production | Vérifié par |
|---|---|---|---|
| Mock du Lab (`mocks/simulation.mock.ts`, `simulation.fixtures.ts`) | frontend | `isMockEnabled()` vaut `false` si `import.meta.env.PROD` ; import dynamique, code mort éliminé du bundle | `security`/tests + `check_no_temp_data.py frontend/dist` |
| `VITE_SIMULATION_MOCK` | `.env`, Compose | `"false"` dans Compose ; ignoré en build prod | `check_no_temp_data.py` |
| Stub IA `AI_STUB` | ai-service | refus de démarrer si `AI_ENV` = recette/production (AS-S1-010) | tests ai-service + script |
| Comptes de seed `DevUserSeeder` | backend | `@Profile("dev")` uniquement ; aucun seed dans `application-prod.yml` | script |
| `DEV_SEED_PASSWORD` | `.env.example` | utile uniquement en profil dev | doc INSTALL |
| `lab-scenarios.ts` / `ScenarioCatalog.java` | front/back | catalogue de démonstration (Annexe E), **conservé** : 5 scénarios officiels, pas une donnée factice de résultat | revue |
| Fixtures générées `gen_lab_mocks.py` | scripts | dev uniquement | — |

Règle : tout nouveau mock doit être ajouté à ce tableau et couvert par `scripts/check_no_temp_data.py`.
