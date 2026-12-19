"""Entry point for `python3 -m topicboard_hub`."""
from __future__ import annotations

import sys

from topicboard_hub.bridge import main as mcp_main
from topicboard_hub.cli import main as cli_main


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "mcp":
        mcp_main(sys.argv[2:])
    else:
        cli_main(sys.argv[1:])


if __name__ == "__main__":
    main()
