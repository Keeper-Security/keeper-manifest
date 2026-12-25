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
from keeper_manifest.core.safe_text import safe_rich_text, safe_text, safe_value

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
        table = Table(title=f"Plan: {safe_rich_text(redact(plan.manifest_name))}")
        table.add_column("Action")
        table.add_column("Type")
        table.add_column("uid_ref")
        table.add_column("Title")
        table.add_column("Keeper UID")
        table.add_column("Note")

        for change in plan.ordered():
            style = _STYLES[change.kind]
            table.add_row(
                Text(safe_text(change.kind.value, mode="terminal"), style=style),
                Text(safe_text(redact(change.resource_type), mode="terminal")),
                Text(safe_text(redact(change.uid_ref), mode="terminal")) if change.uid_ref else "-",
                Text(safe_text(redact(change.title), mode="terminal")),
                Text(safe_text(redact(change.keeper_uid), mode="terminal"))
                if change.keeper_uid
                else "-",
                Text(safe_text(redact(change.reason), mode="terminal")) if change.reason else "",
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
            console.print(f"[yellow]warning:[/] {safe_rich_text(redact(warning['message']))}")
        return _flush(console)

    def render_diff(self, plan: Plan) -> str:
        console = _console()
        console.print(f"[bold]Diff for {safe_rich_text(redact(plan.manifest_name))}[/]")
        for change in plan.changes:
            if change.kind is ChangeKind.NOOP:
                continue
            console.rule(
                f"{safe_rich_text(change.kind.value)} · "
                f"{safe_rich_text(redact(change.resource_type))} · "
                f"{safe_rich_text(redact(change.title))}"
            )
            if change.before:
                console.print("[dim]before:[/]")
                console.print(
                    safe_value(redact(change.before), mode="terminal", allow_newlines=True)
                )
            if change.after:
                console.print("[dim]after:[/]")
                console.print(
                    safe_value(redact(change.after), mode="terminal", allow_newlines=True)
                )
            if change.reason:
                console.print(f"[yellow]{safe_rich_text(redact(change.reason))}[/]")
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
            details_text = ", ".join(
                f"{safe_text(k, mode='terminal')}={safe_text(v, mode='terminal')}"
                for k, v in redacted_details.items()
            )
            table.add_row(
                Text(safe_text(redact(outcome.action), mode="terminal")),
                Text(safe_text(redact(outcome.uid_ref), mode="terminal")),
                Text(safe_text(redact(outcome.keeper_uid), mode="terminal"))
                if outcome.keeper_uid
                else "-",
                Text(details_text),
            )
        console.print(table)
        return _flush(console)


def _console() -> Console:
    return Console(file=io.StringIO(), force_terminal=False, record=True)


def _flush(console: Console) -> str:
    return console.export_text()
