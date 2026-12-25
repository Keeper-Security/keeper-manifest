# Keeper Manifest Deployment Package

Each Keeper Manifest release supports one exact Keeper Commander version. `pyproject.toml` names it.

## Quick install (host)

```bash
cd <keeper-manifest-repo>
bash examples/deploy/install.sh
source .venv-keeper-manifest/bin/activate
keeper-manifest --help
```

## Hermetic container

```bash
docker build -f examples/deploy/Dockerfile -t keeper-manifest:local .
docker run --rm -v $(pwd)/manifests:/manifests keeper-manifest:local validate /manifests/env.yaml
```

## Why pinned

Commander argv surface stability requires exact minor pin. Mismatched Commander
versions silently change `pam rotation edit` / `pam workflow create` flag shapes
and Keeper Manifest plan/apply diverges. The pin in `examples/deploy/requirements-pinned.txt`
captures the full transitive dep set under which the test suite passes.

## Lockstep update procedure

1. `uv pip install -U keepercommander` in scratch venv
2. Run `pytest -q` - fix any breakage
3. Bump the `keepercommander==...` dependency in `pyproject.toml`
4. `pip freeze > examples/deploy/requirements-pinned.txt`, keeping its Commander version equal to `pyproject.toml`
5. Tag Keeper Manifest release matching new Commander minor
