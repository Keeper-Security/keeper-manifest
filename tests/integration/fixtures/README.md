# Integration Fixtures

Integration tests derive their synthetic run-dir from the sibling
upstream migration tool's `run-dir/` fixture, then materialize
test-local variants under pytest `tmp_path`. Keeping mutation variants
generated avoids committing intentionally corrupt JSON, symlinks, and oversized
artifacts while still pinning the variant recipes in `tests/integration/`.
