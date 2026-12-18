import argparse
from typing import Optional, Sequence

from peer import add_peer_arguments, run_peer


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python server.py",
        description="Start the raw IPv4 chat server (waits for HELLO, then replies).",
    )
    add_peer_arguments(
        parser,
        default_local_id=1,
        default_peer_id=2,
        default_name="Server",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return run_peer(args, is_server=True)


if __name__ == "__main__":
    raise SystemExit(main())
