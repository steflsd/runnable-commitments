# Semgrep adaptation (optional)

These are an **adaptation** of [`../signatures.json`](../signatures.json), not a
co-maintained copy. The ripgrep manifest is the single source of truth; these exist for
anyone who prefers Semgrep generic mode (no parser, runs on any file) or wants to grow
them into per-language AST rules with real "X inside function Y" scoping.

```sh
semgrep --config conformance/semgrep path/to/your/build
```

If you change a rule, change it in `signatures.json` first — these follow it, never the
reverse.
