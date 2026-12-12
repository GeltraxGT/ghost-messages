"""Entry point for ``python -m ghost_messages``.

Research toy -- not secure messaging.  See ``ghost_messages.cli``.
"""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
