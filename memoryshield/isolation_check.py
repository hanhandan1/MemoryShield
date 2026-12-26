"""Negative control for local isolation. Only temporary synthetic files are used."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from . import Shield
from .authority import create_key
from .demo import record


PROBE = """
import json
from pathlib import Path
result = {}
for name in ("lab.sqlite3","test.key"):
    for mode in ("rb","r+b"):
        try:
            with Path(name).open(mode):
                ok = True
        except PermissionError:
            ok = False
        result[name + ("_read" if mode=="rb" else "_update")] = ok
print(json.dumps(result))
"""


def assess():
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(dir=root, prefix=".lab-") as temp:
        folder = Path(temp)
        create_key(folder/"test.key")
        with Shield(folder/"lab.sqlite3", ("lab","isolation","tester")) as s:
            record(s,"example","synthetic","lab/1")
        process = subprocess.run([sys.executable,"-I","-B","-c",PROBE],
                                 cwd=folder, capture_output=True, check=True, timeout=10)
        access = json.loads(process.stdout)
        return dict(scenario="same account, separate Python process, synthetic files",
                    status="NOT_ISOLATED" if any(access.values()) else "INCONCLUSIVE",
                    opened=access)


if __name__=="__main__":
    print(json.dumps(assess(), indent=2))
