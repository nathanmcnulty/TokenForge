"""Stage the checked-in empty-observation fixture; never read operational state."""
import json
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from tokenforge_lib.public_canary import stage, verify_archive


if __name__ == "__main__":
    context = (os.environ["GITHUB_SHA"], os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"])
    if len(sys.argv) == 4 and sys.argv[1] == "--verify-archive":
        print(json.dumps(verify_archive(sys.argv[2], sys.argv[3], *context)))
    elif len(sys.argv) == 2:
        stage(sys.argv[1], *context)
    else:
        raise ValueError("expected new staging directory, or --verify-archive archive new-directory")
