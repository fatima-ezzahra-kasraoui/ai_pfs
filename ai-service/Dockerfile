# Service IA FastAPI (AS-S1-005). Execute en utilisateur non privilegie.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
ENV PIP_DEFAULT_TIMEOUT=300 PIP_RETRIES=10
WORKDIR /srv

COPY requirements.txt .
COPY requirements-phishing-v4.txt .
COPY constraints-phishing-v4.txt .
RUN pip install --no-cache-dir -c constraints-phishing-v4.txt -r requirements.txt presidio-analyzer presidio-anonymizer spacy
RUN pip install --no-cache-dir lingua-language-detector==2.2.0
RUN python -m spacy download en_core_web_lg
RUN python -m spacy download fr_core_news_md

RUN pip install --no-cache-dir pypdf==6.1.3

# Connexion du compte Google depuis l'interface : chiffrement du refresh token au repos (AES-256-GCM).
# Ligne séparée pour ne pas invalider le cache des couches lourdes (spaCy, Presidio).
RUN pip install --no-cache-dir "cryptography>=50,<51"

# Base de fuseaux IANA (AGENT_TIMEZONE=Africa/Casablanca) : agenda et dates Gmail dans l'heure locale de l'utilisateur.
RUN pip install --no-cache-dir "tzdata>=2024.1"

# Guard D, option GLiNER (DLP_NER=gliner) : PyTorch CPU + gliner, environ 1 Go de plus. Désactivé par défaut.
# docker compose -p agentshield build --build-arg INSTALL_GLINER=true ai-service
# Versions ÉPINGLÉES : celles du benchmark E4/E8 (docs/guard-d-v2/rapport-experimental.md). Le modèle (révision épinglée dans
# app/guards/output_guard.py) est téléchargé une fois dans le volume hf_cache, puis lu hors ligne (HF_HUB_OFFLINE=1).
# Phishing V4 : dependances Deep Learning CPU.
RUN pip install --no-cache-dir torch==2.15.0 --index-url https://download.pytorch.org/whl/cpu
RUN pip install --no-cache-dir -c constraints-phishing-v4.txt -r requirements-phishing-v4.txt

ARG INSTALL_GLINER=false
RUN if [ "$INSTALL_GLINER" = "true" ]; then \
      pip install --no-cache-dir torch==2.15.0 --index-url https://download.pytorch.org/whl/cpu \
      && pip install --no-cache-dir gliner==0.2.30 transformers==5.22.2 sentencepiece==0.2.3 tiktoken==0.14.0; \
    fi

# `app` importe `evaluation.results` : les deux paquets sont necessaires.
COPY app ./app
COPY evaluation ./evaluation
COPY config ./config
COPY pretrained/phishing_v4 ./pretrained/phishing_v4

ENV PHISHING_HF_CACHE=/opt/phishing-hf
ENV PHISHING_MODEL_PATH=/srv/pretrained/phishing_v4/phishing_v1.joblib
ENV PHISHING_VERSION=v4

# Horizon original : revision exacte du benchmark.
RUN python -c "from huggingface_hub import snapshot_download; snapshot_download(repo_id='Horizon-Labs/phishing-scam-detector-base', revision='a2fb6db407da057a977e2c669e31c11184120f0f', cache_dir='/opt/phishing-hf', allow_patterns=['*.json', '*.safetensors', '*.txt', '*.model'], ignore_patterns=['onnx/*', '*onnx*'])"
RUN chmod -R a+rX /opt/phishing-hf

# Modeles de detection entraines a la construction (quelques secondes, donnees du depot) : classifieur TF-IDF des
# Guards A/B et detecteur de phishing (jeu synthetique multilingue). Sans eux, les guards sont en mode degrade et, avec
# les outils reels, le contenu des e-mails et documents est retire par prudence.
# Conserver l'entrainement existant des Guards A/B.
# Le phishing utilise exclusivement les poids sauvegardes.
RUN python -m evaluation.train_classifier
RUN pip check

RUN useradd --system --create-home --home-dir /home/appuser appuser
RUN mkdir -p /models && chown appuser /models
# Jeton Google connecté depuis l'interface (chiffré) : volume nommé, accessible au seul utilisateur du service.
RUN mkdir -p /var/lib/agentshield/google && chown -R appuser /var/lib/agentshield && chmod 700 /var/lib/agentshield/google
USER appuser
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
