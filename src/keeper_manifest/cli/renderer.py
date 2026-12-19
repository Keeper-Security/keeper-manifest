"""Rich-based renderer for plans, diffs, and apply outcomes."""

from __future__ import annotations

import io

from rich.console import Console
from rich.table import Table
from rich.text import Text

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import redact

_STYLES = {
    ChangeKind.CREATE: "green",
    ChangeKind.UPDATE: "yellow",
    ChangeKind.DELETE: "red",
    ChangeKind.CONFLICT: "bold red",
    ChangeKind.NOOP: "dim",
    ChangeKind.SKIP: "dim",
}


class RichRenderer:
    """Terminal-focused implementation of the :class:`Renderer` protocol.

    All three methods return the rendered table as a plain string (no
    ANSI escapes) so the caller can ``print`` them, capture them for
    tests, or pipe them through other tools. Colour/style information is
    re-applied by Rich when the caller prints to a real TTY.
    """

    def render_plan(self, plan: Plan) -> str:
        console = _console()
        table = Table(title=f"Plan: {redact(plan.manifest_name)}")
        table.add_column("Action")
        table.add_column("Type")
        table.add_column("uid_ref")
        table.add_column("Title")
        table.add_column("Keeper UID")
        table.add_column("Note")

        for change in plan.ordered():
            style = _STYLES[change.kind]
            table.add_row(
                Text(change.kind.value, style=style),
                str(redact(change.resource_type)),
                str(redact(change.uid_ref)) if change.uid_ref else "-",
                str(redact(change.title)),
                str(redact(change.keeper_uid)) if change.keeper_uid else "-",
                str(redact(change.reason)) if change.reason else "",
            )
        console.print(table)
        console.print(
            f"[green]+{len(plan.creates)}[/] create, "
            f"[yellow]~{len(plan.updates)}[/] update, "
            f"[red]-{len(plan.deletes)}[/] delete, "
            f"[bold red]!{len(plan.conflicts)}[/] conflict, "
            f"[dim]·{len(plan.noops)}[/] noop"
        )
        from keeper_manifest.core.uid_continuity import plan_recreate_warnings

        for warning in plan_recreate_warnings(plan):
            console.print(f"[yellow]warning:[/] {warning['message']}")
        return _flush(console)

    def render_diff(self, plan: Plan) -> str:
        console = _console()
        console.print(f"[bold]Diff for {redact(plan.manifest_name)}[/]")
        for change in plan.changes:
            if change.kind is ChangeKind.NOOP:
                continue
            console.rule(
                f"{change.kind.value} · {redact(change.resource_type)} · {redact(change.title)}"
            )
            if change.before:
                console.print("[dim]before:[/]")
                console.print(redact(change.before))
            if change.after:
                console.print("[dim]after:[/]")
                console.print(redact(change.after))
            if change.reason:
                console.print(f"[yellow]{redact(change.reason)}[/]")
        return _flush(console)

    def render_outcomes(self, outcomes: list[ApplyOutcome]) -> str:
        console = _console()
        table = Table(title="Apply results")
        table.add_column("Action")
        table.add_column("uid_ref")
        table.add_column("Keeper UID")
        table.add_column("Details")
        for outcome in outcomes:
            redacted_details = redact(outcome.details)
            table.add_row(
                str(redact(outcome.action)),
                str(redact(outcome.uid_ref)),
                str(redact(outcome.keeper_uid)) if outcome.keeper_uid else "-",
                ", ".join(f"{k}={v}" for k, v in redacted_details.items()),
            )
        console.print(table)
        return _flush(console)


def _console() -> Console:
    return Console(file=io.StringIO(), force_terminal=False, record=True)


def _flush(console: Console) -> str:
    return console.export_text()
