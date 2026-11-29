---
name: gitleaks-github-secret-scanner
description: "Use when the user wants to find leaked secrets on GitHub. Runs the Gitleaks Cloud - GitHub API Key Hunter & Secret Scanner Apify actor through its MCP server: confirm the inputs, make one run, then fetch and show every row."
---

# Gitleaks Cloud - GitHub API Key Hunter & Secret Scanner

Scan GitHub for leaked API keys from 30+ services: Stripe, AWS, OpenAI, Anthropic, Razorpay, Supabase and more. Cloud gitleaks with key pairing.

Follow this plan. It is the README prompt, in the user's words:

> Find leaked secrets on GitHub with Gitleaks Cloud (anshumanatrey/gitleaks-github-secret-scanner).
> 1. Ask me for the GitHub repo, user or organization, and confirm it is mine or one I may scan.
> 2. Run ONE scan. No test runs, no repeats.
> 3. Fetch every finding the run returns, not just the first page, and show them all: secret type, file, line, commit and link, most severe first.

## Using the tool

- The `gitleaks-github-secret-scanner` MCP server (`https://mcp.apify.com?tools=anshumanatrey/gitleaks-github-secret-scanner`) runs the Apify actor `anshumanatrey/gitleaks-github-secret-scanner`. The first call asks the user to sign in to Apify; runs bill to their account.
- A run returns a dataset ID and an item count. Fetch the rows with the dataset tool using a `limit` equal to the item count (page with `offset` past 100). The server suggests 20, but the user pays for every row, so show them all.
- Make one run with every input together; do not start test runs or one run per item.
- No Apify account yet: https://apify.com/anshumanatrey/gitleaks-github-secret-scanner?fpr=free-access (Try for free: $5 of free usage every month, no card).
