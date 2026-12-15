# Mastyf for Dify

**Author:** mastyf-ai · **Version:** 0.0.1 · **Type:** tool · **Source:** https://github.com/mastyf-ai/dify-plugin

Check what your Dify agent is about to do before it happens. This plugin gives Dify two tools:

| Tool | Use it | It answers |
|---|---|---|
| **Check tool call** | before another tool runs | `allow` or `block`: the call would read a credential file, send data out, inject a shell command, reach an internal address (SSRF) and so on |
| **Check tool result** | before the model reads a tool's output | `allow`, `redact` (a secret is replaced, and you get the cleaned text) or `block` (for example a web page carrying hidden instructions) |

The checks are made by **your own Mastyf check service**, which is free and open source
([`@mastyf_ai/check`](https://www.npmjs.com/package/@mastyf_ai/check), source in
[mastyf-ai/mastyf.ai](https://github.com/mastyf-ai/mastyf.ai/tree/main/packages/check)).
The plugin talks only to the address you give it. Nothing is sent to Mastyf.

## Set up the check service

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

## Connect the plugin

1. Install **Mastyf** from the Dify Marketplace.
2. Open **Tools → Mastyf → Authorize** and fill in:
   - **Check service URL:** for example `https://checks.example.com`
   - **Check service token:** the `MASTYF_CHECK_TOKEN` you started the service with
3. Save. The plugin checks that the service answers and holds the same token **without sending
   the token**: it sends a random challenge and checks the service's signed reply. Only after that
   does it use the token, and only with that URL. Redirects are never followed.

## Use it in an agent

Add **Check tool call** (and **Check tool result** if your tools fetch outside content) to the
agent's tools, and add a line like this to its instructions:

> Before you call any tool that reads files, runs commands, queries a database, fetches a URL or
> sends data, call `check_tool_call` with that tool's name and arguments. If the answer is not
> ALLOWED, do not make the call. Before using a tool's output, call `check_tool_result`, and use
> only its `safe_result`.

An agent following instructions is a soft control: a model can still skip a step. For a hard
control, use a workflow.

## Use it in a workflow

Put **Check tool call** before the tool node, then an **IF/ELSE** node on its `allowed` output:

```
[Start] → [Check tool call] → IF allowed is true → [Your tool] → [Check tool result] → [LLM reads safe_result]
                               ELSE              → [Answer: "Blocked: {{reason}}"]
```

## Outputs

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

See [PRIVACY.md](PRIVACY.md). In short: the plugin sends the tool name, arguments, result and
server name only to your own check service. It keeps nothing and sends nothing to Mastyf.

## Support

Questions and bug reports: [GitHub issues](https://github.com/mastyf-ai/dify-plugin/issues) or
mastyf.support@gmail.com. Please report security issues privately by email.

## Licence

MIT. The check service itself is AGPL-3.0.
