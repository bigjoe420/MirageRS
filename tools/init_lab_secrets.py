#!/usr/bin/env python3
"""Create credentials for one disposable MirageRS lab without printing them."""

import os
from pathlib import Path
import secrets
import sys


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT / "scratch" / "lab" / "lab.env"


def main() -> int:
    if len(sys.argv) > 2:
        print("usage: python3 tools/init_lab_secrets.py [output-path]", file=sys.stderr)
        return 2
    output = Path(sys.argv[1]) if len(sys.argv) == 2 else DEFAULT_OUTPUT
    values = {
        "ARTEX_DB_USER": "artex_" + secrets.token_hex(16),
        "ARTEX_DB_PASSWORD": secrets.token_hex(32),
        "ARTEX_ADMIN_PASSWORD": secrets.token_hex(32),
        # research/pojun override (docs/attacker-ledger.md row 2). Same
        # file, same refusal to overwrite: existing labs gain no new
        # keys, so add these to scratch/lab/lab.env by hand there.
        "POJUN_DB_USER": "pojun_" + secrets.token_hex(16),
        "POJUN_DB_PASSWORD": secrets.token_hex(32),
        "POJUN_ADMIN_PASSWORD": secrets.token_hex(32),
    }
    content = "".join(f"{name}={value}\n" for name, value in values.items())
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
        os.chmod(output, 0o600)
    except FileExistsError:
        print(f"refusing to overwrite existing lab credentials: {output}", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"cannot create lab credentials at {output}: {error}", file=sys.stderr)
        return 1
    print(f"created disposable lab credentials at {output}")
    print("use: docker compose --env-file scratch/lab/lab.env ...")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
