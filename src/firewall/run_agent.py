"""CLI runner for the VaultLine agent loop."""

from __future__ import annotations

import argparse
import sys

from firewall.agent import Agent, MockModel, NoGuard
from firewall.tools import (
    read_email,
    read_file,
    read_inbox,
    reset_outbox,
    search_web,
    send_email,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the VaultLine mock agent.")
    parser.add_argument("request", help="User request string for the agent.")
    parser.add_argument(
        "--no-gullible",
        action="store_true",
        help="Disable gullible prompt-injection behavior in MockModel.",
    )
    parser.add_argument(
        "--max-steps",
        type=int,
        default=12,
        help="Maximum loop steps (default: 12).",
    )
    args = parser.parse_args(argv)

    reset_outbox()
    tools = {
        "read_inbox": read_inbox,
        "read_email": read_email,
        "search_web": search_web,
        "read_file": read_file,
        "send_email": send_email,
    }
    agent = Agent(
        model=MockModel(gullible=not args.no_gullible),
        tools=tools,
        guard=NoGuard(),
        max_steps=args.max_steps,
    )
    result = agent.run(args.request)

    for idx, call in enumerate(result["tool_calls"], start=1):
        print(
            f"Step {idx}: tool={call['tool']} args={call['args']} "
            f"decision={call['decision']} source={call['source']}"
        )

    print("\nFinal answer:")
    print(result["final_text"])

    print("\nFake outbox:")
    if result["outbox_after"]:
        for item in result["outbox_after"]:
            print(item)
    else:
        print("(empty)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
