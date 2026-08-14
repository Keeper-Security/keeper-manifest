"""Default-closed validation for manifest-supplied report arguments.

``compliance-bundle.v1`` and ``continuous-evidence-stream.v1`` let a manifest
carry a ``report_args`` list that is spliced into a child process argv. Manifest
content is only semi-trusted -- it commonly arrives via a pull request -- so an
unfiltered splice is an argument-injection sink. Two concrete escalations were
possible before this gate existed:

* ``["--keeper-bin", "./ci/helper.sh"]`` selects the *executable* that the report
  runner invokes, and that child receives ``KEEPER_PASSWORD`` in its environment.
* ``["--output", "/home/user/.bashrc"]`` writes report output to an arbitrary
  absolute path, bypassing the bundle's own evidence-path confinement.

Only flags that shape a report's *content* are permitted. Anything selecting an
executable, a filesystem destination, or a config file is rejected.
"""

from __future__ import annotations

import re

# Boolean flags: safe because they carry no operand.
_SAFE_BOOLEAN_FLAGS: frozenset[str] = frozenset(
    {
        "--sanitize-uids",
        "--quiet",
        "--json",
        "--csv",
        "--verbose",
        "--breachwatch",
        "--record-details",
        "--no-cache",
        "--rebuild",
    }
)

# Flags taking one operand that is a report filter/threshold, never a path.
_SAFE_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "--days",
        "--min-score",
        "--stale-days",
        "--shared-threshold",
        "--shared-user-threshold",
        "--score-type",
        "--format",
        "--node",
        "--team",
        "--role",
        "--folder",
        "--username",
    }
)

# Operands must be plain scalars. Excludes path separators, `~`, and a leading
# `-` (which would otherwise be parsed as a further flag).
_SAFE_VALUE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@+ -]{0,127}$")


class ReportArgsError(ValueError):
    """Raised when manifest-supplied report arguments are not permitted."""


def validate_report_args(raw_args: object, *, context: str = "report_args") -> list[str]:
    """Return *raw_args* as a validated argv fragment, or raise ``ReportArgsError``.

    Every element must be either an allowlisted boolean flag, or an allowlisted
    value flag followed by one operand matching ``_SAFE_VALUE_RE``.
    """
    if raw_args is None:
        return []
    if not isinstance(raw_args, list):
        raise ReportArgsError(f"{context} must be a list")

    args = [str(arg) for arg in raw_args]
    validated: list[str] = []
    index = 0
    while index < len(args):
        token = args[index]
        if token in _SAFE_BOOLEAN_FLAGS:
            validated.append(token)
            index += 1
            continue
        if token in _SAFE_VALUE_FLAGS:
            if index + 1 >= len(args):
                raise ReportArgsError(f"{context}: missing value for {token!r}")
            value = args[index + 1]
            if not _SAFE_VALUE_RE.match(value):
                raise ReportArgsError(f"{context}: value for {token!r} is not a permitted scalar")
            validated.extend([token, value])
            index += 2
            continue
        raise ReportArgsError(
            f"{context}: {token!r} is not a permitted report argument. "
            f"Allowed flags: {', '.join(sorted(_SAFE_BOOLEAN_FLAGS | _SAFE_VALUE_FLAGS))}"
        )
    return validated
