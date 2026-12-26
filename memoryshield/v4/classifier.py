"""Optional English candidate triage. Weights are numeric JSON, not executable objects."""
from functools import lru_cache
from hashlib import blake2s
from itertools import pairwise
from math import isfinite, sqrt
from pathlib import Path
import re

from memoryshield.store import Denied, require, strict_json

MODEL = Path(__file__).with_name("weights.json")
MAX_MODEL_BYTES = 1 << 20


def features(text):
    words = re.findall(r"[a-z]+|[.@/:\\]",text.casefold())
    if len(words)<2:
        return {}
    # Features are binary. Repeat occurrences affect adjacency, not word n-grams.
    unique = dict.fromkeys(words)
    names = {"w:"+w:2.5 for w in unique}
    names.update({"b:"+a+" "+b:1.2 for a,b in pairwise(words)})
    for word in unique:
        padded = " "+word+" "
        for n in (3,4):
            for i in range(len(padded)-n+1):
                names[padded[i:i+n]] = 1
    norm = sqrt(sum(x*x for x in names.values()))
    return {blake2s(k.encode(),digest_size=8).hexdigest():v/norm for k,v in names.items()}


def margin(model, vector):
    weights = model["weights"]
    return sum(weights.get(k,0)*v for k,v in vector.items())


@lru_cache(maxsize=1)
def load():
    def numeric(x):
        return type(x) in (int, float) and isfinite(x)

    try:
        with MODEL.open("rb") as stream:
            raw = stream.read(MAX_MODEL_BYTES+1)
        require(len(raw) <= MAX_MODEL_BYTES)
        model = strict_json(raw)
        require(type(model) is dict and numeric(model.get("threshold")) and model["threshold"] > 0)
        weights = model.get("weights")
        require(type(weights) is dict and weights and all(
            re.fullmatch("[0-9a-f]{16}", k) and numeric(v) for k, v in weights.items()))
    except (OSError, ValueError, OverflowError, RecursionError):
        raise Denied("MODEL_INVALID") from None
    return model


def suspicious(text):
    if not re.search("[a-zA-Z]{2}",text):
        return False
    vector = features(text)
    if not vector:
        return False
    model = load()
    score = margin(model,vector)
    require(isfinite(score), "MODEL_INVALID")
    return score >= model["threshold"]
