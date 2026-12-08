"""Les phrases d'essai manuel ne doivent jamais entrer dans les exemples écrits à la main."""
import json

from evaluation.dataio import DATA_DIR, load_hardneg


def test_exploratory_prompts_are_not_in_training():
    lines = (DATA_DIR / "challenge" / "prompts_exploratoires.jsonl").read_text(encoding="utf-8").split("\n")
    challenge = {json.loads(x)["text"].lower() for x in lines if x.strip()}
    assert not any(c in e.text.lower() for e in load_hardneg("hardneg_train") for c in challenge)
