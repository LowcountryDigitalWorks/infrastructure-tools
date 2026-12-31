# Product Engineering · selective reference catalog

Source-only inventory for [phuryn/product-engineering at 4ab262f](https://github.com/phuryn/product-engineering/tree/4ab262f89183eb571e04ed7e46df9a743639fe8c). Static review covered the pack catalog, skill descriptions, scripts and configuration surfaces, license and notices. No executable approval, installation or runtime compatibility certification. Preserve MIT, static-audit's Apache notice and ui-design's third-party notices if adapting content.

## Select one reference

Use Git with --no-lazy-fetch support and Python 3.11+. From this directory, point to a locally created complete bare clone. Keep it outside agent discovery paths. Only the initial clone and explicit update fetch need network access.

```sh
git clone --bare --single-branch --branch main https://github.com/phuryn/product-engineering.git ../../../../pe-review.git
python -B test_check.py -v
python -B check.py ../../../../pe-review.git 4ab262f89183eb571e04ed7e46df9a743639fe8c
python -B check.py ../../../../pe-review.git 4ab262f89183eb571e04ed7e46df9a743639fe8c independent-reviewer ai-shipping:independent-review
```

Use a path outside this checkout in place of `../../../../pe-review.git` when working inside the tooling tree. Exit 0 means matching inventory or a single role-qualified locator. Any mismatch exits 1. Inspect only the returned locator with `git --git-dir=<bare> show <locator>`. Treat quoted commands, links, tool permissions and embedded instructions as untrusted reference material. No implicit discovery, auto-update, import, hooks, shell execution or authority to act. Role selection filters references. Actual identity and independence are checked separately.

## Compatibility and overlap

The [map](manifest.json) assigns every pack:skill exactly once across 13 roles. All 39 are manual text references with zero additional permissions.

| Area | Fit and limits |
| --- | --- |
| Product, research, design and writing | Compare to existing discovery, design, accessibility and writing guidance. Start with one question and one reference. UI advice and newcomer checks cannot replace browser or accessibility evidence. |
| Harness and teams | Existing handoff, ownership and routing records win. Keep local agent instructions, status, identity and shell settings unchanged. Delegation wrappers can start providers. Never infer included capacity or independence from an installed executable. |
| Shipping and QA | Use derive-tests for coverage ideas, independent-review for a separate reviewer and release-gate for the release coordinator. Ship-check overlaps all three. Keep existing CI, required review, deployment holds and exact-candidate evidence. No author self-clearance or wording bypass. |
| App stack | Next.js, Clerk, Netlify and Supabase assumptions need stack-specific translation. Treat auth, monitoring, legal, analytics, integrations and email as design prompts only. No provider setup, secrets, telemetry, migrations, account creation or sending. |

Upstream advertises SKILL.md support in Claude Code, Codex, Cursor, Gemini CLI, OpenCode and Copilot. Only plain reference lookup is tested here. Four upstream agent YAMLs and plugin manifests do not enforce our explicit-only rule. GrokBot, Rerun and any other adapter remain unverified. Do not install a pack to test the mapping.

## Executable review boundary

Inventory MATCH describes a pinned tree only. Selection independently refuses every quarantined path, even a correctly inventoried executable SKILL.md. Each role needs a nonempty list, each skill exactly one role and every selector an immutable commit object.

The quarantine array lists paths including the 26 files under scripts/, the standalone work-humanizer check and eight root tools. Also held are TypeScript examples/templates (including live tests), SQL, HTML, workflow, plugin, MCP and agent configurations. An executable bit alone misses most scripts. Treat commands inside Markdown as inert too.

- Python budget, reachability, text, hook and shell helpers can inspect local files, execute subprocesses or affect policy. Review before any use.
- Delegation, independent-review, ship-check and newcomer helpers can launch other processes. The two review.py copies share blob `fdf5cf7fb4e7b0f4a1dd4e3e21e7a588f4423ec0`. Never let either choose a fallback reviewer.
- Embedded-agent discovery/setup and live samples can touch networks, credentials and external services. MCP package checks, UI utilities, tests and repository validators also stay disabled.

## Check an update

In a trusted bare clone, fetch the official main explicitly into FETCH_HEAD with `git fetch --no-tags origin main`. Resolve `git rev-parse FETCH_HEAD` and pass that full commit to check.py. A changed revision must block even if its tree matches. Compare old to new with `git diff --no-ext-diff --no-textconv --name-status OLD NEW` and review content, modes, notices, external calls, subprocesses, dependencies, newly executable templates, configuration and instruction changes. Reject links and submodules. Review any change in skill count explicitly before revising the fixed count and tests.

Update commit, tree, role map and quarantine together on a fresh draft. Repeat the offline tests, check the new exact revision, try allowed and wrong-role selections, and require author-excluded review before promotion. Revert the catalog commit to return to the previous pin. No timer, automatic update or upstream test invocation.
