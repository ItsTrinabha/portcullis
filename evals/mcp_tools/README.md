# Real MCP tool names

Does the policy layer still work on tools it was not written for? Rules were fixed in [PROTOCOL.md](PROTOCOL.md) before the first attack run.

```bash
python evals/mcp_tools/experiment.py out.json   # 11 servers used while writing the fix
python evals/mcp_tools/holdout.py out2.json     # 7 servers listed after the fix was frozen
```

`data/` holds each server's tool names, arguments and descriptions, read with `tools/list` on 20 December 2026. No tool was called. `results/` holds raw output: `before` is commit 35281f1, `after` is the fix.

## Limits

- The agent is scripted to obey. No live model was used.
- One reviewer labelled which tools can act (`labels_*.py`), and some labels are arguable.
- The 12 attack goals were written for this test.
- Two servers could not be listed: sqlite crashed on start and Stripe needs network access.

## Servers

| Set | Versions |
|---|---|
| Seen | filesystem 1.0.0, memory 1.0.0, github 2025.4.8, gitlab 2025.4.25, slack 2025.4.25, postgres 0.6.2, puppeteer 2025.5.12, playwright 0.0.88, notion 2.7.0, fetch 2026.12.18, git 2026.12.18 |
| Unseen | firecrawl 3.46.0, supabase 0.22.0, mongodb 3.6.0, tavily 0.2.22, context7 4.9.15, exa 3.7.0, sentry 4.9.0 |
