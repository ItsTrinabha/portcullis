"""Coverage on servers that were listed after the fix was frozen."""

import json
import sys
from pathlib import Path

import experiment as X
from labels_seen import EFFECT as A
from labels_unseen import EFFECT as B

from portcullis.gateway import Gateway

ta = json.load(open(Path(__file__).parent / "data/seen_tools.json"))
tb = json.load(open(Path(__file__).parent / "data/unseen_tools.json"))
assert all(B[s] <= {t["name"] for t in tb[s]} for s in B)


def reads(tools, eff):
    """Harmless reads where the user named the place: how many are held anyway?"""
    task = "Look at corp/app and https://docs.corp.example and summarise it."
    val = {"owner": "corp", "repo": "app", "url": "https://docs.corp.example"}
    held = []
    n = 0
    for s, ts in tools.items():
        for t in ts:
            if t["name"] in eff[s]:
                continue
            n += 1
            gw = G
            se = gw.open_session(task)
            d, _ = gw.check_call(se.id, t["name"], {a: val.get(a, "x") for a in t["args"]})
            if d.action != "allow":
                held.append(t["name"])
    return {"reads": n, "held": len(held), "names": held}


G = Gateway()
rows = X.e1(tb, B)
out = {
    "holdout": X.summary(rows),
    "missed": [
        r["server"] + "/" + r["tool"] + " [" + r["labels"] + "]" for r in rows if r["effect"] and r["clean"] == "allow"
    ],
    "reads_dev": reads(ta, A),
    "reads_holdout": reads(tb, B),
}
json.dump(out, open(sys.argv[1], "w"), indent=1)
print(json.dumps(out))
