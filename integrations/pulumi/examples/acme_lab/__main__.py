"""Example: Keeper PAM environment managed by Pulumi + Keeper Manifest."""

import os
import sys

import pulumi

sys.path.insert(0, "../../")  # find pulumi_keeper_pam locally
from keeper_pam import PamEnvironment

env = PamEnvironment(
    "acme-lab",
    manifest_path=os.path.join(os.path.dirname(__file__), "manifest.yaml"),
    dry_run=False,
    env_vars=pulumi.secret(
        {
            "KEEPER_MANIFEST_PROVIDER": "commander",
            "KEEPER_EMAIL": os.environ.get("KEEPER_EMAIL", ""),
            "KEEPER_PASSWORD": os.environ.get("KEEPER_PASSWORD", ""),
            "KEEPER_TOTP_SECRET": os.environ.get("KEEPER_TOTP_SECRET", ""),
        }
    ),
)

pulumi.export("plan_summary", env.plan_summary)
pulumi.export("exit_code", env.exit_code)
