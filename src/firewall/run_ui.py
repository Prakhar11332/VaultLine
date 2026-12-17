"""One-command launcher for the VaultLine Sorting Office UI and FastAPI bridge."""

from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
from pathlib import Path

import uvicorn

PROJECT_ROOT = Path(__file__).resolve().parents[2]
FRONTEND_DIR = PROJECT_ROOT / "frontend"
FRONTEND_DIST = FRONTEND_DIR / "dist"


def _ensure_frontend_built(force_build: bool = False) -> None:
    if not force_build and (FRONTEND_DIST / "index.html").is_file():
        return
    if not (FRONTEND_DIR / "package.json").is_file():
        raise FileNotFoundError(f"Frontend not found at {FRONTEND_DIR}")
    print("Building frontend bundle (offline @fontsource included)...", flush=True)
    subprocess.run(["npm", "run", "build"], cwd=str(FRONTEND_DIR), check=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Start VaultLine Sorting Office UI.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8000, help="Port (default: 8000).")
    parser.add_argument(
        "--build",
        action="store_true",
        help="Force rebuilding frontend/dist before starting.",
    )
    parser.add_argument(
        "--dev",
        action="store_true",
        help="Run Vite dev server (:5173) alongside FastAPI (:8000).",
    )
    args = parser.parse_args(argv)

    if args.dev:
        vite_proc = subprocess.Popen(
            ["npm", "run", "dev", "--", "--host", args.host],
            cwd=str(FRONTEND_DIR),
        )

        def _cleanup(*_: object) -> None:
            if vite_proc.poll() is None:
                vite_proc.terminate()

        signal.signal(signal.SIGINT, _cleanup)
        signal.signal(signal.SIGTERM, _cleanup)
        print(f"Frontend dev server: http://{args.host}:5173", flush=True)
        print(f"API server:          http://{args.host}:{args.port}", flush=True)
        try:
            uvicorn.run("firewall.api:app", host=args.host, port=args.port, reload=False)
        finally:
            _cleanup()
            vite_proc.wait(timeout=5)
        return 0

    _ensure_frontend_built(force_build=args.build)
    print(f"VaultLine Sorting Office running at http://{args.host}:{args.port}", flush=True)
    uvicorn.run("firewall.api:app", host=args.host, port=args.port, reload=False)
    return 0


if __name__ == "__main__":
    os.environ.setdefault("PYTHONPATH", str(PROJECT_ROOT / "src"))
    raise SystemExit(main(sys.argv[1:]))
