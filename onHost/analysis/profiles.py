"""Shared CLI arguments and result locations for the three analysis profiles."""


def add_ablation_options(parser):
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--no-loop", dest="ablation_profile", action="store_const", const="no-loop",
                       help="Use key flow and file I/O without loops or repeated blocks.")
    group.add_argument("--no-key-flow", dest="ablation_profile", action="store_const",
                       const="no-key-flow", help="Use loops, repeated blocks and file I/O without key flow.")


def output_name(name, profile):
    if profile in (None, "full"):
        return name
    if profile not in ("no-loop", "no-key-flow"):
        raise ValueError(f"Invalid analysis profile {profile}")
    return f"{name}-{profile}"
