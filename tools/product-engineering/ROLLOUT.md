# Explicit reference selection

For OfficePC Work, use the local shell and request exactly one pack:skill. The [review map](manifest.json) fixes the roles, immutable upstream commit and quarantine inventory. [LDW guidance](reference.json) contains a short adaptation for each skill and a boundary for each role. This is a reference, with no tool permission. It cannot approve work or establish that an actual reviewer is independent.

## Manual checklist

1. Use a trusted copy of this tooling revision, Python 3.11+ and Git with --no-lazy-fetch. Set aside a complete locally created bare upstream mirror outside agent discovery paths as described in [README](README.md). Keep the policy and checker together. No agent configuration or credentials are needed for selection.
2. From this folder run `python -B -m unittest discover -s . -p "test_*.py" -v`. Confirm all ten tests and the pinned check.py inventory. Verify that the work owner selected the role, purpose and single reference. Never infer identity from a supplied role.
3. Run one command below with the actual offline mirror path. Check the exact commit, role and skill before using the returned text. A failed call returns a fixed HOLD and exit 1. Stop on that result. Never try another role automatically.
4. Only put the selected output into the authorized task. Do not pass the entire map, untrusted upstream Markdown, executable helpers or agent configuration. Do not invoke another model. Close the reference when the task ends. Rollback requires only discontinuing selection.

```sh
python -B reference.py ../../../../pe-review.git 4ab262f89183eb571e04ed7e46df9a743639fe8c quality ai-shipping:derive-tests work-text
python -B reference.py ../../../../pe-review.git 4ab262f89183eb571e04ed7e46df9a743639fe8c quality ai-shipping:derive-tests local-json
```

Both forms perform the same explicit role and quarantine check. The text output gives one scoped instruction, role authority, common limits and an exact locator. Structured output uses ldw.reference.v1 and the same fields. No wildcard, fallback, native skill launch, dispatch or plugin discovery is supported. The adapter reads Git object metadata only. The upstream body is neither returned nor interpreted.

## Observations and holds

- OfficePC Work local shell confirmed. PowerShell 7 and Windows PowerShell 5.1 produced text. Git Bash produced JSON. Both formats were checked across all 39 selections against the pin. Each excluded the other 38 IDs.
- One-off byte measurement at this pin, UTF-8 before shell line-ending conversion and trailing CLI newline. Work text 338–466 bytes (median 375), compact JSON 434–562 (median 471). For comparison the 39 upstream frontmatter blocks including delimiters totaled 9,577 bytes. Only the chosen output is needed in a task. This does not measure host token usage, caching or any native agent context.
- Native Codex, Gemini, Cursor and OpenCode integration is SOURCE_ONLY/HOLD. Local command names were visible. No verified per-role loader contract, execution sandbox or proof of disabled implicit invocation was established. GrokBot and Rerun are SOURCE_ONLY/HOLD pending a read-only single-reference input channel, verified actor binding, no auto-execution, included-only admission and delivery evidence. No runtime session was launched.
- On a future update, first follow the inventory review in README. Review the role boundaries, guidance and upstream notices. After independent approval regenerate the adapter PIN as SHA-256 over the UTF-8 compact sorted-key JSON array [manifest, reference] using reference.compact. The pin detects drift within a trusted checkout. It cannot authenticate its own source. Repeat all selections, negative tests and measurements before promotion.
