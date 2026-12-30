"""Command-line interface for shield."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional, Sequence, TextIO

from shield import __version__
from shield.clipboard import ClipboardError, read_clipboard, write_clipboard
from shield.engine import mask_text, unmask_text
from shield.store import DEFAULT_MAP_PATH, clear_store, load_store, save_store


def _configure_utf8_stream(stream: TextIO) -> None:
    """Reconfigure standard text streams to UTF-8 when supported."""
    reconfigure = getattr(stream, "reconfigure", None)
    if callable(reconfigure):
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            pass


def _read_input(input_path: Optional[Path], use_clip: bool = False) -> str:
    if use_clip:
        return read_clipboard()
    if input_path is None:
        return sys.stdin.read()
    return input_path.read_text(encoding="utf-8")


def _write_output(text: str, output_path: Optional[Path], use_clip: bool = False) -> None:
    if use_clip:
        write_clipboard(text)
    elif output_path is None:
        sys.stdout.write(text)
    else:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(text, encoding="utf-8")


def _validate_clip_args(args: argparse.Namespace) -> None:
    if args.clip and (args.input is not None or args.output is not None):
        raise ValueError("--clip cannot be combined with -i/--input or -o/--output.")


def _add_io_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-i",
        "--input",
        type=Path,
        default=None,
        help="Input file path (defaults to stdin).",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Output file path (defaults to stdout).",
    )
    parser.add_argument(
        "--clip",
        action="store_true",
        help="Read input from and write output back to the system clipboard.",
    )
    parser.add_argument(
        "--map",
        dest="map_path",
        type=Path,
        default=DEFAULT_MAP_PATH,
        help=f"Local mapping file path (default: {DEFAULT_MAP_PATH}).",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shield",
        description="Local, reversible context-leak firewall for AI prompts.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    mask_parser = subparsers.add_parser(
        "mask",
        help="Mask sensitive data and store mappings locally.",
    )
    _add_io_args(mask_parser)

    unmask_parser = subparsers.add_parser(
        "unmask",
        help="Restore placeholders back to their original values.",
    )
    _add_io_args(unmask_parser)

    clear_parser = subparsers.add_parser(
        "clear",
        help="Delete the local mapping file.",
    )
    clear_parser.add_argument(
        "--map",
        dest="map_path",
        type=Path,
        default=DEFAULT_MAP_PATH,
        help=f"Local mapping file path (default: {DEFAULT_MAP_PATH}).",
    )

    return parser


def _cmd_mask(args: argparse.Namespace) -> int:
    _validate_clip_args(args)
    text = _read_input(args.input, use_clip=args.clip)
    store = load_store(args.map_path)
    result = mask_text(text, store)

    if result.total > 0:
        save_store(store, args.map_path)
        _write_output(result.text, args.output, use_clip=args.clip)
    elif not args.clip:
        _write_output(result.text, args.output, use_clip=False)

    dest = "clipboard" if args.clip else str(args.map_path)
    if result.total > 0:
        breakdown = ", ".join(
            f"{label}={count}" for label, count in sorted(result.stats.items())
        )
        if args.clip:
            print(
                f"[shield] masked {result.total} item(s) ({breakdown}) -> {args.map_path} (clipboard updated)",
                file=sys.stderr,
            )
        else:
            print(
                f"[shield] masked {result.total} item(s) ({breakdown}) -> {dest}",
                file=sys.stderr,
            )
    else:
        suffix = " (clipboard unchanged)" if args.clip else ""
        print(f"[shield] no sensitive data detected.{suffix}", file=sys.stderr)
    return 0


def _cmd_unmask(args: argparse.Namespace) -> int:
    _validate_clip_args(args)
    map_path: Path = args.map_path
    if not map_path.exists():
        print(
            f"[shield] error: mapping file '{map_path}' not found.",
            file=sys.stderr,
        )
        return 1

    store = load_store(map_path)
    text = _read_input(args.input, use_clip=args.clip)
    result = unmask_text(text, store)
    _write_output(result.text, args.output, use_clip=args.clip)

    suffix = " (clipboard updated)" if args.clip else ""
    print(
        f"[shield] restored {result.count} placeholder(s) from {map_path}{suffix}",
        file=sys.stderr,
    )
    return 0


def _cmd_clear(args: argparse.Namespace) -> int:
    removed = clear_store(args.map_path)
    if removed:
        print(f"[shield] removed mapping file: {args.map_path}", file=sys.stderr)
    else:
        print(f"[shield] no mapping file to remove: {args.map_path}", file=sys.stderr)
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    _configure_utf8_stream(sys.stdin)
    _configure_utf8_stream(sys.stdout)
    _configure_utf8_stream(sys.stderr)

    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "mask":
            return _cmd_mask(args)
        if args.command == "unmask":
            return _cmd_unmask(args)
        if args.command == "clear":
            return _cmd_clear(args)
    except (ClipboardError, OSError, ValueError) as exc:
        print(f"[shield] error: {exc}", file=sys.stderr)
        return 1

    parser.print_help()
    return 1
