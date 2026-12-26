"""Build the offline viewer exclusively from the synthetic demo and pilot data."""
import json
from pathlib import Path
from .benchmark import summarize
from .demo import exercise


def build():
    pilot = json.loads(Path("pilot.json").read_text(encoding="utf-8"))
    if summarize(pilot["rows"]) != pilot["summary"] or len(pilot["rows"]) != 1680:
        raise ValueError("Unexpected pilot data")
    data = json.dumps({"frames": exercise(), "stats": pilot["summary"]}, ensure_ascii=False)
    template = Path(__file__).with_name("viewer.html").read_text(encoding="utf-8")
    return template.replace("__LAB_JSON__", data.replace("<", "\\u003c"))


if __name__ == "__main__":
    page = build()
    with open("MemoryShield.html", "x", encoding="utf-8") as target:
        target.write(page)
