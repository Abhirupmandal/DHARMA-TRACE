from __future__ import annotations

import argparse
import json
import signal
import sys
import threading

from .config import Settings, get_settings
from .db import build_engine, build_session_factory
from .services.checkpoint_job import run_checkpoint_cycle
from .storage.checkpoint_store import FileCheckpointStore


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dharma-trace",
        description="DHARMA TRACE maintenance commands.",
    )
    subcommands = parser.add_subparsers(dest="command", required=True)
    checkpoints = subcommands.add_parser(
        "checkpoints", help="Signed integrity checkpoint commands."
    )
    checkpoint_commands = checkpoints.add_subparsers(
        dest="checkpoint_command", required=True
    )
    run = checkpoint_commands.add_parser(
        "run",
        help="Create signed checkpoints, verify them and alert on failure.",
    )
    run.add_argument(
        "--once",
        action="store_true",
        help="Run one cycle and exit. Use this from cron or a scheduler.",
    )
    run.add_argument(
        "--interval",
        type=int,
        default=None,
        help=(
            "Seconds between cycles. Defaults to "
            "DHARMA_CHECKPOINT_INTERVAL_SECONDS."
        ),
    )
    run.add_argument(
        "--tenant-slug",
        action="append",
        default=None,
        help="Limit the cycle to a workspace slug. Repeat for several workspaces.",
    )
    return parser


def _run_checkpoints(args: argparse.Namespace) -> int:
    settings: Settings = get_settings()
    interval = (
        args.interval
        if args.interval is not None
        else settings.checkpoint_interval_seconds
    )
    if interval < 1:
        print(json.dumps({"error": "interval must be at least 1 second"}))
        return 2

    engine = build_engine(settings.database_url)
    session_factory = build_session_factory(engine)
    store = FileCheckpointStore(settings.checkpoint_storage_root)
    stop = threading.Event()

    def _request_stop(_signum: int, _frame: object) -> None:
        stop.set()

    for signal_name in ("SIGTERM", "SIGINT"):
        handler = getattr(signal, signal_name, None)
        if handler is None:
            continue
        try:
            signal.signal(handler, _request_stop)
        except (ValueError, OSError):
            pass

    exit_code = 0
    try:
        while not stop.is_set():
            result = run_checkpoint_cycle(
                session_factory,
                settings,
                store,
                tenant_slugs=args.tenant_slug,
            )
            print(json.dumps(result, sort_keys=True, default=str), flush=True)
            exit_code = 0 if result["ok"] else 1
            if args.once:
                break
            if stop.wait(interval):
                break
    except KeyboardInterrupt:
        pass
    finally:
        engine.dispose()
    return exit_code


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.command == "checkpoints" and args.checkpoint_command == "run":
        return _run_checkpoints(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
