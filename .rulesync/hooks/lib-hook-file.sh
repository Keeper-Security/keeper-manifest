#!/usr/bin/env bash
# Shared helper: read a Write/Edit-style tool hook payload from stdin and
# print the edited file's path. Different agent tools name the field
# differently (tool_input.file_path, tool_input.path, params.path, ...),
# so this tries the common shapes and falls back to nothing.
set -euo pipefail

hook_edited_file() {
  local payload
  payload="$(cat)"
  [[ -z "$payload" ]] && return 0

  if command -v jq >/dev/null 2>&1; then
    printf '%s' "$payload" | jq -r '
      .tool_input.file_path // .tool_input.path //
      .params.file_path // .params.path //
      .file_path // .path // empty
    ' 2>/dev/null
  fi
}
