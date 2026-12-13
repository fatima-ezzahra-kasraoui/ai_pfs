#!/usr/bin/env python3
"""AS-S4-023 : contrôle statique de docker-compose.yml (sans Docker)."""
import pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
errors: list[str] = []

# Découpe grossière des services (indentation de 2 espaces sous `services:`).
body = text.split("\nservices:\n", 1)[1].split("\nnetworks:\n", 1)[0]
services = {m.group(1): m.group(2) for m in re.finditer(r"^  ([a-z0-9-]+):\n((?:(?:    .*|)\n?)*)", body, re.M)}

for name in ("postgres", "ai-service", "backend", "frontend", "frontend-dev"):
    if name not in services:
        errors.append(f"service manquant : {name}")

def ports(svc: str) -> list[str]:
    return re.findall(r'^\s+- "([^"]+:\d+)"', services.get(svc, ""), re.M)

for svc in ("postgres", "ai-service"):
    if "ports:" in services.get(svc, ""):
        errors.append(f"{svc} ne doit jamais publier de port")
for p in ports("backend"):
    if not p.startswith("127.0.0.1:"):
        errors.append(f"backend : port publié hors loopback ({p})")
for svc in ("postgres", "ai-service", "backend"):
    if "healthcheck:" not in services.get(svc, ""):
        errors.append(f"{svc} : healthcheck manquant")
for svc, dep in (("backend", "postgres"), ("backend", "ai-service"), ("frontend", "backend")):
    if not re.search(rf"{dep}:\n\s+condition: service_healthy", services.get(svc, "")):
        errors.append(f"{svc} doit attendre {dep} (service_healthy)")
if 'profiles: ["dev"]' not in services.get("frontend-dev", ""):
    errors.append("frontend-dev doit être dans le profil dev")
if "profiles" in services.get("frontend", ""):
    errors.append("frontend (production) ne doit pas être dans un profil")
for img in re.findall(r"^\s+image:\s*(\S+)", text, re.M):
    if ":" not in img or img.endswith(":latest"):
        errors.append(f"image non épinglée : {img}")
if "hf_cache" not in text:
    errors.append("volume hf_cache (cache des modèles HuggingFace) manquant")
if re.search(r"^  internal:\n    internal: true", text, re.M) is None:
    errors.append("réseau internal doit être `internal: true`")
if "ai-service" in services and "public" in re.search(r"networks: \[([^\]]*)\]", services["ai-service"]).group(1):
    errors.append("ai-service ne doit pas être sur le réseau public")

for f in ("frontend/Dockerfile", "frontend/nginx.conf"):
    if not (ROOT / f).exists():
        errors.append(f"fichier manquant : {f}")
ng = (ROOT / "frontend/nginx.conf").read_text(encoding="utf-8")
for needle in ("proxy_pass http://backend:8080", "X-Content-Type-Options", "frame-ancestors 'none'", "server_tokens off"):
    if needle not in ng:
        errors.append(f"nginx.conf : {needle} absent")

if errors:
    print("\n".join(errors)); sys.exit(1)
print("OK : docker-compose.yml conforme.")
