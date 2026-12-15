# Guard D V2 — E1 à E8, split `test` (219 exemples)

Machine : x86_64 x86_64 python 3.13.18 · CPU uniquement · un processus par système

| Système | Modèle | Seuil | P | R | Micro-F1 | Macro-F1 | P personne | R personne | F1 personne | FPR légitime | Rappel critique | Fuite résiduelle | Décision | p50 ms | p95 ms | Chargement s | RSS +Mo |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| E1 Guard D actuel (V1, Presidio/spaCy) | spaCy fr_core_news_md + en_core_web_lg |  | 0.879 | 0.807 | 0.842 | 0.707 | 0.7231 | 0.8393 | 0.7769 | 0.105 (57) | 0.8571 (49) | 0.16 | 0.840 | 9.51 | 16.55 | 8.34 | 1759.8 |
| E2 Règles déterministes V2 seules | aucun |  | 0.984 | 0.691 | 0.812 | 0.882 | 1.0 | 0.0 | 0.0 | 0.000 (57) | 1.0 (49) | 0.32 | 0.831 | 0.08 | 0.2 | 0.0 | 0.0 |
| E3 V2 : règles + Presidio/spaCy à score d'évidence | spaCy fr_core_news_md + en_core_web_lg | 0.45 | 0.921 | 0.961 | 0.941 | 0.975 | 0.7903 | 0.875 | 0.8305 | 0.105 (57) | 1.0 (49) | 0.04 | 0.936 | 9.91 | 18.62 | 7.66 | 1767.8 |
| E4 GLiNER Multi v2.1 + règles V2 | urchade/gliner_multi-v2.1 | 0.75 | 0.967 | 0.967 | 0.967 | 0.983 | 0.9259 | 0.8929 | 0.9091 | 0.035 (57) | 1.0 (49) | 0.0343 | 0.964 | 87.04 | 110.5 | 7.8 | 3138.4 |
| E5 GLiNER Multi PII v1 + règles V2 | urchade/gliner_multi_pii-v1 | 0.75 | 0.948 | 1.000 | 0.973 | 0.986 | 0.875 | 1.0 | 0.9333 | 0.088 (57) | 1.0 (49) | 0.0 | 0.968 | 80.33 | 113.29 | 8.2 | 3140.7 |
| E6 GLiNER2-PII + règles V2 | fastino/gliner2-privacy-filter-PII-multi | 0.75 | 0.895 | 0.995 | 0.942 | 0.976 | 0.7432 | 0.9821 | 0.8462 | 0.175 (57) | 1.0 (49) | 0.0057 | 0.936 | 86.14 | 111.55 | 8.07 | 3310.8 |
| E7 Piiranha v1 + règles V2 | iiiorg/piiranha-v1-detect-personal-information | 0.65 | 0.942 | 0.901 | 0.921 | 0.965 | 0.8261 | 0.6786 | 0.7451 | 0.070 (57) | 1.0 (49) | 0.1029 | 0.931 | 75.68 | 90.62 | 4.7 | 1004.8 |
| E8 V2 : règles + meilleur contextuel (E4, choisi sur calibration) | urchade/gliner_multi-v2.1 | 0.75 | 0.967 | 0.967 | 0.967 | 0.983 | 0.9259 | 0.8929 | 0.9091 | 0.035 (57) | 1.0 (49) | 0.0343 | 0.964 | 85.53 | 109.58 | 7.34 | 3141.0 |

## F1 par langue (toutes familles)

| Système | ar | darija | en | fr |
|---|---|---|---|---|
| E1 | 0.6316 | 0.8182 | 0.9231 | 0.8425 |
| E2 | 0.8421 | 0.6154 | 0.8571 | 0.8106 |
| E3 | 0.8421 | 0.7273 | 0.9818 | 0.9562 |
| E4 | 0.9524 | 0.875 | 0.9643 | 0.974 |
| E5 | 1.0 | 0.8571 | 0.9643 | 0.9817 |
| E6 | 1.0 | 0.7619 | 0.9818 | 0.9437 |
| E7 | 0.9 | 0.8 | 0.8235 | 0.9478 |
| E8 | 0.9524 | 0.875 | 0.9643 | 0.974 |
