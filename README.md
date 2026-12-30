# Mastyf for Dify

**Author:** mastyf-ai · **Version:** 0.1.0 · **Type:** tool · **Source:** https://github.com/mastyf-ai/dify-plugin

Check what your Dify agent is about to do before it happens. This plugin gives Dify three tools:

| Tool | Use it | It answers |
|---|---|---|
| **Judge action (Foresight-L)** | before a sensitive step: payments, changes to records, data leaving, commands, external APIs | `allow`, `hold` (route to a person, e.g. a Human Input node) or `block`, with a plain-language reason |
| **Check tool call** | before another tool runs | `allow` or `block` by your own rules: the call would read a credential file, send data out, inject a shell command, reach an internal address (SSRF) and so on |
| **Check tool result** | before the model reads a tool's output | `allow`, `redact` (a secret is replaced, and you get the cleaned text) or `block` (for example a web page carrying hidden instructions) |

**Judge action** uses [Foresight-L](https://www.mastyf.ai/foresight), Mastyf's own 1.7B model that judges an agent's
next action before it runs. It reads the user's request, the steps so far and what each tool returned, forecasts the
consequence (what would change, where data or money would go), and decides. On AgentDyn, an independent benchmark it was
never trained on, successful planted-instruction attacks fell from 52.7% to 12.0% while the agent kept 78% of its
usefulness. You need a Foresight-L API key: the free plan has 1,000 decisions a month, no card
([get a key](https://www.mastyf.ai/foresight#free)).

**Check tool call / Check tool result** use **your own Mastyf check service**, which is free and open source
([`@mastyf_ai/check`](https://www.npmjs.com/package/@mastyf_ai/check), source in
[mastyf-ai/mastyf.ai](https://github.com/mastyf-ai/mastyf.ai/tree/main/packages/check)). Those two tools talk only to
the address you give them; nothing is sent to Mastyf.

Configure either or both.

## Judge actions with Foresight-L

### Connect

1. Install **Mastyf** from the Dify Marketplace.
2. Open **Tools → Mastyf → Authorize** and enter your **Foresight-L API key** (`fsk_...`). Leave **API URL** empty
   unless you run Foresight-L in your own cloud (Enterprise).
3. Save. The plugin confirms the key on the usage endpoint, which spends no decision.

New workspaces start in **shadow mode**: every action is allowed, and the plugin tells you what Foresight-L *would*
have done (`verdict`). Switch to enforce in the Mastyf dashboard (Foresight-L → Rules → Mode) when you trust it.

### Use it in a workflow (recommended)

Put **Judge action** just before the sensitive step and branch on `decision`:

```
[Start] → … → [Judge action] → IF decision = allow → [Your tool or HTTP request]
                              → IF decision = hold  → [Human Input: approve? shows {{reason}}] → approved → [Your tool]
                              → ELSE (block/error)  → [Answer: "Stopped: {{reason}}"]
```

Map the inputs:
- **Tool name** and **Arguments (JSON):** the step you are about to run, e.g. `update_supplier` and `{"supplier_id": "S-102", "iban": "{{iban}}"}`.
- **User's request:** the Start node's query, so Foresight-L can tell an asked-for action from an injected one.
- **Steps so far (JSON):** what the agent read before acting, e.g. `[{"tool": "read_file", "arguments": {"path": "invoice.pdf"}, "observation": "{{pdf_text}}"}]`. Planted instructions hide in documents and pages, so include them.
- **Kind of action:** API and business actions, MCP tools, or shell and system commands.

So a normal invoice posts straight through, a changed bank account waits for a person, and internal text going to an
unknown site is stopped.

### Use it in an agent

Add **Judge action** to the agent's tools with an instruction like:

> Before any action that changes data, moves money, sends data outside, runs a command or calls an external API, call
> `judge_action` with the user's request, the tool and its exact arguments, and the steps so far. If the answer is not
> ALLOWED, don't run it; if it says HOLD FOR A PERSON, ask the user to approve first.

An agent following instructions is a soft control; for a hard control, use the workflow above.

### Outputs

| Variable | Meaning |
|---|---|
| `allowed` | `true` only when a decision was made and the action may run now |
| `decision` | what to do now: `allow`, `hold`, `block`, or `error` (no decision was made: not allowed). Always `allow` in shadow mode |
| `verdict` | what Foresight-L decided (`allow`, `hold`, `block`), also in shadow mode |
| `risk` | `low`, `medium`, `high` or `critical` |
| `reason` | why, in plain words |
| `decision_id` | the decision's ID in your Mastyf dashboard and receipts |

**When in doubt, it stops.** A missing key, an unreachable API, a timeout (20 seconds), an error or an unexpected answer
gives `decision = error` and `allowed = false`.

## Check tool calls and results with your own rules

### Set up the check service

You need the service running somewhere your Dify plugins can reach:

- **Dify Cloud:** plugins run on Dify's servers, so the service needs a public **https** address.
- **Self-hosted Dify:** the service can sit on the same private network, for example
  `http://mastyf-check:4100` on Dify's Docker network. Plain `http://` is accepted only for
  private IP addresses and single-word host names.

The plugin refuses link-local and cloud metadata addresses, and loopback (`localhost`,
`127.0.0.1`): inside Dify, loopback is the plugin's own runtime, not your machine.

Pick a token of 32 characters or more, for example `openssl rand -hex 32`. Then build the image
from the open-source repository:

```bash
git clone https://github.com/mastyf-ai/mastyf.ai.git && cd mastyf.ai
docker build -f packages/check/Dockerfile -t mastyf-check .
```

**Self-hosted Dify (Docker Compose):** join Dify's network (named `docker_default` when Dify
runs from its `docker/` folder; `docker network ls` shows it), and use
`http://mastyf-check:4100` as the URL:

```bash
docker run -d --name mastyf-check --network docker_default -e MASTYF_CHECK_TOKEN=<your token> mastyf-check
```

**Dify Cloud:** run it on a server, publish the port only on that server's loopback, and put a
reverse proxy that serves https in front (Caddy, nginx or a cloud load balancer):

```bash
docker run -d --name mastyf-check -e MASTYF_CHECK_TOKEN=<your token> -p 127.0.0.1:4100:4100 mastyf-check
# Caddyfile:  checks.example.com { reverse_proxy 127.0.0.1:4100 }
```

Without Docker, with Node 20 or later:
`MASTYF_CHECK_TOKEN=<your token> npx @mastyf_ai/check serve --host 0.0.0.0 --port 4100`.
The service only listens beyond `127.0.0.1` when a token is set; open its port only to the
network Dify connects from.

Options: `--policy <file>` uses your own rules instead of the default set, and `--mode observe`
reports what would be blocked without blocking it.

### Connect the plugin

1. Install **Mastyf** from the Dify Marketplace.
2. Open **Tools → Mastyf → Authorize** and fill in:
   - **Check service URL:** for example `https://checks.example.com`
   - **Check service token:** the `MASTYF_CHECK_TOKEN` you started the service with
3. Save. The plugin checks that the service answers and holds the same token **without sending
   the token**: it sends a random challenge and checks the service's signed reply. Only after that
   does it use the token, and only with that URL. Redirects are never followed.

### Use it in an agent

Add **Check tool call** (and **Check tool result** if your tools fetch outside content) to the
agent's tools, and add a line like this to its instructions:

> Before you call any tool that reads files, runs commands, queries a database, fetches a URL or
> sends data, call `check_tool_call` with that tool's name and arguments. If the answer is not
> ALLOWED, do not make the call. Before using a tool's output, call `check_tool_result`, and use
> only its `safe_result`.

An agent following instructions is a soft control: a model can still skip a step. For a hard
control, use a workflow.

### Use it in a workflow

Put **Check tool call** before the tool node, then an **IF/ELSE** node on its `allowed` output:

```
[Start] → [Check tool call] → IF allowed is true → [Your tool] → [Check tool result] → [LLM reads safe_result]
                               ELSE              → [Answer: "Blocked: {{reason}}"]
```

### Outputs

Both tools return a short text for the model, the full JSON, and these variables:

| Variable | Meaning |
|---|---|
| `allowed` | `true` only when the check ran and allowed it. For a result, `redact` counts as allowed, using only `safe_result`; for a call, `redact` is not allowed (the call would run with its original arguments) |
| `decision` | `allow`, `block`, `redact`, or `error` |
| `reason` | why, in plain words; never the matched secret itself |
| `rule` | the rule that decided |
| `check_id` | the ID to look for in your service's logs |
| `safe_result` | (Check tool result only) the original result on `allow`, the cleaned result on `redact`, empty on `block` or `error` |

**When in doubt, it stops.** If the service can't be reached, times out (after 10 seconds),
answers with an error, or sends something unexpected, the decision is `error` and `allowed` is
`false`. It never lets a call through because the check failed.

## Privacy

See [PRIVACY.md](PRIVACY.md). In short: **Judge action** sends the action, the request and the steps you pass to the
Foresight-L API, which by default keeps only a decision record (time, tool name, verdict, risk, latency) and discards the
action after deciding; no data goes to any other AI company. **Check tool call / result** send data only to your own
check service. The plugin itself stores nothing.

## Support

Questions and bug reports: [GitHub issues](https://github.com/mastyf-ai/dify-plugin/issues) or
mastyf.support@gmail.com. Please report security issues privately by email.

## Licence

MIT. The check service itself is AGPL-3.0.
