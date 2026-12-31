"""Original toy harness, no game/engine required."""
import json
import os
from pathlib import Path
import sys

mode = sys.argv[1]
result = Path(os.environ["PASSPACT_RESULT"])
jid = os.environ["PASSPACT_JOB_ID"]
seed = int(os.environ["PASSPACT_SEED"])
metrics = {"passed": 10}
if mode == "retry":
    metrics["passed"] = 2 if result.parent.name == "000001" else 10
elif mode == "badlog":
    print("SCRIPT ERROR: toy fixture intentionally emitted an error", file=sys.stderr)
elif mode == "splitlog":
    sys.stdout.buffer.write(b" " * 65533 + b"SCRIPT ERROR: toy error\n")
elif mode == "missing":
    sys.exit(0)
elif mode == "malformed":
    result.write_text('{"bad":', encoding="utf-8")
    sys.exit(0)
elif mode == "nonfinite":
    metrics["passed"] = float("nan")
elif mode == "wrongseed":
    seed += 1
elif mode == "extra":
    metrics["extra"] = 42
elif mode == "boolean":
    metrics["passed"] = True
elif mode == "duplicate":
    result.write_text('{"job_id":"%s","seed":%s,"metrics":{"passed":10,"passed":10}}' % (jid, seed), encoding="utf-8")
    sys.exit(0)
elif mode == "exit":
    sys.exit(7)
elif mode == "sleep":
    import time
    time.sleep(2)
elif mode == "customlog":
    print("FAIL: intentional error marker")
elif mode != "pass":
    sys.exit(9)
result.write_text(json.dumps({"job_id": jid, "seed": seed, "metrics": metrics}), encoding="utf-8")
print("toy test finished")
