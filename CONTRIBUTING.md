# Contributing

- Change shared files in `catalog/`, `rules/`, `schemas/`, `method/`, `LICENSE`, or `NOTICE`, never
  their copies under `plugin/`. Then run `python3 scripts/sync-assets`. It checks the content, updates the
  copies, and records their SHA-256 in `shipped.py`. Never edit that file yourself. After a merge
  conflict in it, run the command again.
- A schema may use only the keywords that `scripts/validate-catalog` lists for its type, and must limit
  every value. A new keyword also needs code in `schema_problems()` and a test.
- To ship a new file, list it in `scripts/common.py`. `scripts/sync-assets` refuses any file in these
  folders that is not listed, so keep private notes and drafts elsewhere.
- Before sending a change, run the commands under "Working on it" in `REFERENCE.md`. All must pass.
- Scripts use only the Python standard library and must run on Python 3.9.
- Put unit tests in `tests/unit/`, whole-repository tests in `tests/cumulative/`, and test files in
  `tests/testdata/`.
- Keep the ID of an existing attack or question. Use the next unused number for a new one. New
  attacks need expert approval, and any change to a record needs a new `catalog_version` or
  `question_bank_version`.
- `format_version` changes only when a file that was valid before would no longer be accepted, or
  would mean something else. `id_digests` is optional in format 1, so older files stay valid with
  `--generic`. This repository's own files must have it. Adding it changes no record, so it needs no
  new version.
- `severity` of an attack is optional in format 1 too, and this repository's own catalog must have one for
  each attack. Adding or changing one changes a record, so it needs a new `catalog_version`. Keep `review`
  at `Draft` until an expert has checked it. Then remove its temporary `level`, if it has one.
- When you add or remove records, update `id_digests` in the same file: the number of records and
  the SHA-256 of their sorted IDs, joined with line feeds. `scripts/validate-catalog` prints the
  value it found.
- Write attack descriptions in your own words. Name ISO standards by number only, and do not copy
  their text.
- Do not add UN R155 references. That mapping must first be redone from the official text. The
  validator refuses every number 155 in the shared files, except in `CWE-155`, `CAPEC-155`, and
  `SP 800-155`, so reword a text that contains it for another reason, and skip it in record IDs.
- Never add customer data, real threat models, real credentials, or the names of real companies,
  products, or people as examples.

By contributing, you agree that your work is licensed under the Apache License 2.0.
