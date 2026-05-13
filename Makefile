.PHONY: sbom deptry

PYTHON ?= python3

sbom:
	@if cyclonedx-py environment --help >/dev/null 2>&1; then \
		cyclonedx-py environment "$$($(PYTHON) -c 'import sys; print(sys.executable)')" \
			--pyproject pyproject.toml \
			--of JSON \
			-o sbom.json; \
	else \
		cyclonedx-py -o sbom.json -F json; \
	fi

deptry:
	$(PYTHON) -m deptry keeper_manifest \
		--optional-dependencies-dev-groups dev \
		--known-first-party keeper_manifest \
		--package-module-name-map PyJWT=jwt,protobuf=google \
		--per-rule-ignores 'DEP001=keeper_manifest_drift_watch|keeper_manifest_mcp_server|keeper_manifest_webui,DEP002=mcp|python-hcl2,DEP003=keeper_manifest_drift_watch|keeper_manifest_mcp_server|keeper_manifest_webui'
