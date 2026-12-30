# Privacy policy: Mastyf plugin for Dify

_Last updated: 30 December 2026 (version 0.1.0)_

## Summary

The plugin has two independent tools, and you choose which to configure:

| Tool | Where data goes | Configured by |
|---|---|---|
| **Judge action (Foresight-L)** | Mastyf's Foresight-L API (Mastyf Labs, hosted on Amazon Web Services, us-east-1), or your own Foresight-L deployment if you enter its URL | Foresight-L API key |
| **Check tool call / Check tool result** | Only the Mastyf check service **you run yourself**; nothing reaches Mastyf Labs | Check service URL and token |

If you configure only the check service, no data leaves your infrastructure, exactly as in version 0.0.1. The plugin itself stores nothing, and has no analytics, telemetry or update checks.

## Judge action (Foresight-L)

### What leaves Dify

Each time the tool runs, the plugin makes one HTTPS request to the Foresight-L API URL (by default `https://api.mastyf.ai`) containing:

- the name of the tool or API the agent is about to call, and its arguments;
- the user's request, if you map it into the tool;
- the earlier steps you pass in `history` (tool names, arguments and what each tool returned; each returned value is cut at 20,000 characters);
- the action profile you selected (API, MCP or system) and the Dify session ID, so decisions from one run can be grouped.

These can contain whatever your agent's tools handle, including personal data. Send only what the decision needs: you control what goes into the tool's inputs. When you save credentials, the plugin makes one request to the API's usage endpoint to confirm the key; it sends no data from your apps and spends no decision.

The model that makes the decision is Mastyf's own (Foresight-L, trained on an open base model) and runs on Mastyf's servers. **No data is sent to any other AI company.**

### What Mastyf stores, and for how long

As published at https://www.mastyf.ai/data:

- **Stored by default, per decision:** a decision ID, your workspace, the time, the tool name, the policy profile and mode, the verdict, the risk score and how long the decision took. This is what your dashboard and usage counts are built from.
- **Not stored by default:** the action itself (arguments, request, history and tool results). It is processed in memory to reach the verdict and then discarded. A workspace admin can switch on payload storage in the Foresight-L policy settings (for example to review held actions); it is off unless you turn it on.
- **Signed receipts** commit to the action only by a salted hash, so a receipt never contains the payload, secrets or personal data.
- **Training:** Mastyf does not train its models on customer actions or decisions without a separate written agreement.
- **Retention and deletion:** decision records are kept while your workspace is active so you can audit them. Email rudraneel.das@mastyf.ai and Mastyf deletes your workspace's decision records, stored payloads and API keys within 30 days, or sooner when you close your account.
- **Where it runs:** Amazon Web Services, United States (us-east-1). Enterprise customers can run Foresight-L in their own cloud account and enter its URL in the plugin; then actions never reach Mastyf's servers.

### Credentials

- The Foresight-L API key is stored by Dify as a **secret** credential field, under Dify's own privacy policy. The plugin does not write it anywhere else.
- The key is sent only in the `Authorization` header, only to the configured API URL, over HTTPS (plain HTTP is accepted only for a private address, such as an in-cloud deployment on a private network).
- The plugin never follows redirects, so the key cannot be forwarded to another address, and it never puts the key, or any text from an API error, in its messages or logs.
- Keys can be revoked at any time in the Mastyf dashboard.

### Network destinations

Only the Foresight-L API URL: `https://api.mastyf.ai` by default, or the URL you enter.

## Check tool call / Check tool result (self-hosted)

### What it sends, and where

Each time one of its tools runs, the plugin makes one HTTPS (or, on a private network, HTTP)
request to **your check service URL** containing:

- **Check tool call:** the tool name, its arguments, the MCP server name (if you set one), and
  the label `dify` as the agent name.
- **Check tool result:** the tool name, the tool's result, its arguments (if given) and the MCP
  server name (if you set one).

These can contain whatever your agent's tools handle, including personal data. They go only to
the address you configured. When you save the credentials, the plugin also sends one request to
your service's health endpoint with a random challenge; that request contains no data from your
apps and does not contain your token.

### Network destinations

The plugin has **no fixed network destinations**. It connects only to the check service URL you
provide. It does not follow redirects, so it can't be sent on to another address. It has no
analytics, telemetry or update checks.

### What the plugin stores

Nothing. The plugin keeps no data between requests and writes no files. Your check service URL
and token are stored by Dify as plugin credentials (the token as a secret field) under Dify's own
privacy policy.

### Your check service

The check service is software you run on your own infrastructure. What it logs, and for how long,
is up to you as its operator. By default it writes one line per decision to its standard error
(the time, the tool name, the decision, the rule and an ID; never argument values, results,
matched text or the token), keeps a short in-memory list of recent blocks with the same kind of
detail, and does not send data anywhere.

## Contact

Mastyf Labs: rudraneel.das@mastyf.ai · mastyf.support@gmail.com · https://www.mastyf.ai
