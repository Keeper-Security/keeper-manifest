"""`keeper-manifest run` — agent identity broker sub-package.

Exports the Click command object so ``keeper_manifest/cli/main.py`` can register it with a
single import.  All orchestration logic lives in ``keeper_manifest.core.agent_broker``; this
package only contains the thin CLI→core adapters and the ``run_cmd`` Click
command.
"""

from keeper_manifest.cli._run.cmd import run_cmd

__all__ = ["run_cmd"]
