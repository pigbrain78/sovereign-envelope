"""Allow ``python -m sovereign_envelope <subcommand>``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
