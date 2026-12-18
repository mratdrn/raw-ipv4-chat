import argparse
from typing import Optional, Sequence

from peer import add_peer_arguments, run_peer


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python client.py",
        description="Start the raw IPv4 chat client (initiates the HELLO handshake).",
    )
    add_peer_arguments(
        parser,
        default_local_id=2,
        default_peer_id=1,
        default_name="Client",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return run_peer(args, is_server=False)


if __name__ == "__main__":
    raise SystemExit(main())
