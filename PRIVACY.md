# Privacy policy: Mastyf plugin for Dify

_Last updated: 15 December 2026_

## Summary

This plugin sends data **only to the Mastyf check service you run yourself**, at the URL you
enter. It does not send any data to Mastyf Labs or to anyone else, and it stores nothing.

## What the plugin sends, and where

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

## Network destinations

The plugin has **no fixed network destinations**. It connects only to the check service URL you
provide. It does not follow redirects, so it can't be sent on to another address. It has no
analytics, telemetry or update checks.

## What the plugin stores

Nothing. The plugin keeps no data between requests and writes no files. Your check service URL
and token are stored by Dify as plugin credentials (the token as a secret field) under Dify's own
privacy policy.

## Your check service

The check service is software you run on your own infrastructure. What it logs, and for how long,
is up to you as its operator. By default it writes one line per decision to its standard error
(the time, the tool name, the decision, the rule and an ID; never argument values, results,
matched text or the token), keeps a short in-memory list of recent blocks with the same kind of
detail, and does not send data anywhere.

## Contact

Mastyf Labs: mastyf.support@gmail.com · https://www.mastyf.ai
