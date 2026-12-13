#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

MODEL_DIR="${AGENTSHIELD_MODEL_DIR:-$PWD/ai-service/models_cache}"

export MODEL_DIR

BUILD="$(mktemp -d)"

# Git Bash : Python natif Windows attend des chemins Windows.
if command -v cygpath >/dev/null 2>&1; then
    BUILD="$(cygpath -m "$BUILD")"
    MODEL_DIR="$(cygpath -m "$MODEL_DIR")"
    export MODEL_DIR
fi

trap 'rm -rf -- "$BUILD"' EXIT

export BUILD

python - <<'PY'
import os
import io
import json
import shutil
import hashlib
import zipfile
import subprocess

from pathlib import Path

root = Path.cwd()
service = root / "ai-service"
build = Path(os.environ["BUILD"])
models = Path(os.environ["MODEL_DIR"])

manifest = json.loads(
    (service / "pretrained-manifest.json")
    .read_text(encoding="utf-8")
)

# Exporter uniquement le code versionne.
archive = subprocess.check_output([
    "git", "archive",
    "--format=zip",
    "HEAD",
    "ai-service/"
])

with zipfile.ZipFile(io.BytesIO(archive)) as z:

    for item in z.infolist():

        if item.is_dir():
            continue

        if not item.filename.startswith("ai-service/"):
            continue

        relative = item.filename.removeprefix("ai-service/")

        if relative.startswith((
            "evaluation/data/raw/",
            "evaluation/data/external/",
            "evaluation/data/phishing/external/",
            "models_cache/"
        )):
            continue

        target = build / relative

        assert target.resolve().is_relative_to(
            build.resolve()
        )

        target.parent.mkdir(
            parents=True, exist_ok=True
        )

        target.write_bytes(z.read(item))

shutil.copy2(
    service / "Dockerfile.pretrained",
    build / "Dockerfile"
)

shutil.copy2(
    service / "requirements-models.txt",
    build / "requirements-models.txt"
)

target_dir = build / "models_cache"
target_dir.mkdir(exist_ok=True)

for model in manifest["models"]:

    source = models / model["file"]

    if not source.is_file():

        raise SystemExit(
            f"Modele preentraine manquant : {source}\n"
            "Recuperer un artefact autorise."
        )

    digest = hashlib.sha256(
        source.read_bytes()
    ).hexdigest()

    if digest != model["sha256"]:

        raise SystemExit(
            f"SHA256 invalide : {source}"
        )

    shutil.copy2(
        source, target_dir / model["file"]
    )

    print(model["file"], "| SHA256 OK")

# Exclure les contenus non necessaires.
(build / ".dockerignore").write_text(
    """
.venv
venv
**/__pycache__
**/*.pyc
**/.pytest_cache
.env
.env.*
**/credentials.json
**/client_secret*.json
**/token.json
**/token.pickle
**/service-account*.json
evaluation/data/raw
evaluation/data/external
evaluation/data/phishing/external
experimental
models_cache/*
!models_cache/guard_a_best.joblib
!models_cache/phishing_best.joblib
""".strip() + "\n",
    encoding="utf-8"
)

print("Contexte de construction prepare.")
print("Aucun entrainement necessaire.")
PY

docker build \
    --tag agentshield-ai-pretrained:rc01 \
    "$BUILD"

echo "Image preentrainee disponible localement."
