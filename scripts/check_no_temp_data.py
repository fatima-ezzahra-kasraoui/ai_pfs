#!/usr/bin/env python3
"""AS-S4-027 : aucune donnée temporaire en recette/production.
Usage : python scripts/check_no_temp_data.py [dist_frontend]
Vérifie : service Compose de recette sans mock/stub/seed, bundle frontend sans mock (si dist fourni)."""
import pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
errors: list[str] = []

compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
for lineno, line in enumerate(compose.splitlines(), 1):
    code = line.split("#", 1)[0]
    if re.search(r'VITE_SIMULATION_MOCK:\s*"?true', code) or re.search(r'AI_STUB:\s*"?true', code):
        errors.append(f"docker-compose.yml:{lineno}: mock/stub activé : {line.strip()}")
    if re.search(r"AI_ENV:\s*\"?(dev|test)\b", code):
        errors.append(f"docker-compose.yml:{lineno}: AI_ENV de développement dans Compose : {line.strip()}")

prod = ROOT / "backend/src/main/resources/application-prod.yml"
if prod.exists() and re.search(r"seed|DEV_SEED", prod.read_text(encoding="utf-8"), re.I):
    # le commentaire explicatif est toléré ; une clé de configuration non
    for line in prod.read_text(encoding="utf-8").splitlines():
        if not line.lstrip().startswith("#") and re.search(r"seed", line, re.I):
            errors.append(f"application-prod.yml: seed configuré : {line.strip()}")

seeder = (ROOT / "backend/src/main/java/ma/agentshield/auth/DevUserSeeder.java").read_text(encoding="utf-8")
if '@Profile("dev")' not in seeder:
    errors.append("DevUserSeeder doit rester @Profile(\"dev\")")

if len(sys.argv) > 1:
    dist = pathlib.Path(sys.argv[1])
    for js in dist.rglob("*.js"):
        text = js.read_text(encoding="utf-8", errors="ignore")
        for marker in ("SIMULATION_FIXTURES", "mockSimulationBackend", "scenario-1\":{\"unprotected"):
            if marker in text:
                errors.append(f"{js.name}: marqueur de mock présent ({marker})")

if errors:
    print("\n".join(errors))
    sys.exit(1)
print("OK : aucune donnée temporaire active en recette/production.")
