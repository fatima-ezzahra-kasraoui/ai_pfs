"""Horizon ModernBERT adapte par LoRA pour AgentShield AI."""

from __future__ import annotations

import hashlib
import os
import json
import threading
from pathlib import Path
from typing import Any

ROOT = (
    Path(__file__).resolve().parents[2]
    / "pretrained"
    / "phishing_v4"
)


class DeepPhishingDetector:

    def __init__(
        self,
        model: Any,
        tokenizer: Any,
        fraud_index: int,
    ) -> None:
        self.model = model
        self.tokenizer = tokenizer
        self.fraud_index = fraud_index
        self.lock = threading.Lock()

    @classmethod
    def load(cls) -> DeepPhishingDetector:
        import torch
        from peft import PeftModel
        from transformers import (
            AutoTokenizer,
            AutoModelForSequenceClassification,
        )

        manifest = json.loads(
            (ROOT / "manifest.json").read_text(
                encoding="utf-8"
            )
        )

        adapter = ROOT / "lora_adapter"

        for filename, field in (
            (
                "adapter_model.safetensors",
                "weights_sha256"
            ),
            (
                "adapter_config.json",
                "config_sha256"
            ),
        ):
            digest = hashlib.sha256(
                (adapter / filename).read_bytes()
            ).hexdigest()

            if digest != manifest["lora"][field]:
                raise ValueError(
                    "Integrite adaptateur invalide"
                )

        config = manifest["base_model"]

        tokenizer = AutoTokenizer.from_pretrained(
            config["name"],
            revision=config["revision"],
                cache_dir=os.environ.get("PHISHING_HF_CACHE"),
            trust_remote_code=False,
            local_files_only=True,
        )

        base = (
            AutoModelForSequenceClassification
            .from_pretrained(
                config["name"],
                revision=config["revision"],
                cache_dir=os.environ.get("PHISHING_HF_CACHE"),
                trust_remote_code=False,
                local_files_only=True,
                use_safetensors=True,
            )
        )

        model = PeftModel.from_pretrained(
            base,
            adapter,
            is_trainable=False,
        )

        model = model.merge_and_unload(
            safe_merge=True
        )

        model.eval()

        fraud_index = next(
            int(k)
            for k, v in model.config.id2label.items()
            if v.lower() == "fraud"
        )

        return cls(
            model,
            tokenizer,
            fraud_index
        )

    def score(
        self,
        subject: str,
        body: str,
    ) -> float:

        import torch

        with self.lock, torch.inference_mode():

            inputs = self.tokenizer(
                subject + "\n" + body,
                truncation=True,
                max_length=256,
                return_tensors="pt",
            )

            logits = self.model(**inputs).logits

            return float(
                torch.softmax(
                    logits, dim=-1
                )[0, self.fraud_index].item()
            )
