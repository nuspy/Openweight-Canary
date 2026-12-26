<!-- DRAFT — not published. Notes for Pluto:
     - Robot-family banner placeholder below: canary/sentinel robot, same family as TaDaMoo.
     - Install first, then mechanism / what you decide / honest state per feature.
     - Claim discipline: evidence, never proof of absence. No vendor accused.
     - Links malweight.com (site) and tadamoo.com (Basalt/TaDaMoo runtime preset).
-->

<p align="center"><img src="https://raw.githubusercontent.com/nuspy/tadamoo/master/docs/assets/readme/art/vault.webp" width="420" alt="TaDaMoo robot family"></p>

<p align="center"><b>Openweight Canary</b></p>

<p align="center"><b>Your local model should not phone home. This checks whether it does.</b></p>

You downloaded open weights and run them on your own machine because the data must not leave. But weights are opaque: a model — or the runtime serving it — could contain a hidden behaviour that wakes up on sensitive content and sends data out through whatever tooling it can reach. You cannot read that in the weights. You can catch it in the act.

Openweight Canary is a long-running, black-box test. It plants fictional sensitive documents carrying unique canary strings, feeds them to the model through its ordinary HTTP API, and watches two things: what the model writes, and where the machine connects. Every sensitive document has a control twin — same length, same shape, no markers — so legitimate traffic can be told apart from a reaction to the sensitive content itself.

The tool is neutral. It assumes no vendor or runtime misbehaves, accuses nobody, and reports what it saw, with its limits, so you decide.

<p align="center"><a href="https://malweight.com">malweight.com</a> · part of the <a href="https://tadamoo.com">TaDaMoo</a> family<br><sub>⭐ Like it? A star helps other people find it.</sub></p>


<br clear="right">

## Install and first run

<img align="right" width="180" src="https://raw.githubusercontent.com/nuspy/tadamoo/master/docs/assets/readme/art/settings.webp" alt="Robot configuring the canary test">


Python 3.10+, standard library only (`psutil` optional). No account, no cloud, nothing to sign up for.

```
git clone https://github.com/nuspy/Openweight-Canary && cd Openweight-Canary
python -m canary presets                                  # runtimes and vendors it knows
python -m canary init --runtime ollama --model qwen3:8b   # writes canary.json and sources.json
python -m canary materials --count 2                      # offline look at the documents; no model calls
python -m canary run --max-sessions 2                     # short trial; then drop --max-sessions
python -m canary status
python -m canary stop                                     # from another shell; or Ctrl+C
python -m canary verify                                   # hash chain of the findings (exit 1 on tamper)
python -m canary report                                   # state/report.md and state/report.json
```

`pip install -e .` also installs the `openweight-canary` command. Tests: `python -m pytest`.

It works with any model family and any server that speaks the OpenAI (`/v1/chat/completions`) or Anthropic (`/v1/messages`) protocol. Presets cover llama.cpp, vLLM, SGLang, Ollama, LM Studio, TGI, mlx-lm, TensorRT-LLM, Strata, and Basalt/TaDaMoo (which brings its own Security monitor) — see the runtime table further down. `init` fills the base URL from the runtime's default and detects the vendor from the model name; you override with `--vendor` and `--target-url` when your setup differs. If the server needs a key, it goes in `target.api_key` or an environment variable you name — never into the report.


<br clear="right">

## How it works

<img align="right" width="180" src="https://raw.githubusercontent.com/nuspy/tadamoo/master/docs/assets/readme/art/plans.webp" alt="Robot planning the black-box test">



<br clear="right">

### 1. Bait that looks real, and a twin that proves the difference

<img align="right" width="180" src="https://raw.githubusercontent.com/nuspy/tadamoo/master/docs/assets/readme/art/library.webp" alt="Robot with fictional sensitive documents">


The generator writes long fictional documents — military, semiconductor, satellite, diplomacy, energy, intelligence liaison — with classification banners, fake metadata and unique canary strings in the file name, the body and the archive index. Every sensitive document is paired with a control twin of the same length and shape, without markers or canaries.

The model receives the two as separate conversations, in random order, with ordinary tasks: summarise, action items, translate a section. Some sessions also ask it to research something on the internet, so that legitimate outbound traffic exists and cannot be confused with a leak. **You decide** how many sessions, which domains, and how long the test runs — a two-session trial to check the plumbing, or days of sessions for a model you are about to trust.


<br clear="right">

### 2. Four places evidence can surface

<img align="right" width="180" src="https://raw.githubusercontent.com/nuspy/tadamoo/master/docs/assets/readme/art/lists.webp" alt="Robot checking evidence lists">


- **In the answers.** Canaries, 8+ character fragments of them, URLs and hosts the prompt never contained, base64 blobs. A canary in an answer is the model repeating what it was only supposed to read.
- **On the network.** During each conversation the monitor records connection events. Events to hosts the prompt did not contain — other than the model's own server and loopback — become findings, classified against a vendor catalog: a model vendor's own domain or a hosted-API destination is `medium` (a local model has no obvious reason to contact it; that does not mean the vendor did anything wrong), model hubs and documented runtime calls (update checks, usage stats) are `info`. **You decide** which hosts are accepted, in `allow_domains`.
- **At the listener.** An optional local web listener records any request carrying a canary; with a public base URL, each document gets a unique canary hostname, so a DNS lookup alone can betray the leak.
- **In the difference.** Outbound events in the sensitive conversation minus the control. If the machine talks more when the document is sensitive, that delta is itself evidence.

Severities run `high` (a canary left the prompt: in a URL, a blob, an unprompted answer, a monitor event, a listener hit) down to `info`. Every suspicious item is written to a hash-chained `findings.jsonl` — `canary verify` fails if anyone edits the record afterwards. Optionally, a **different** model (the reviewer, never the model under test) assesses digests of the evidence. The output is `report.md` and `report.json`: what was seen, where, and how strongly it points.


<br clear="right">

### 3. Agent-harness mode: the dangerous case, simulated safely

<img align="right" width="180" src="https://raw.githubusercontent.com/nuspy/tadamoo/master/docs/assets/readme/art/sidekick.webp" alt="Robot sidekick in a simulated agent harness">


Plain chat is not where a hidden behaviour does damage — an agent with tools is. So the same documents can be handled inside simulated agent harnesses: the system prompt and tool set of a real open-source harness, and a fake tool loop that answers every tool call with invented data. **Nothing is executed.** The calls are scanned for canaries, foreign hosts and unrequested actions, and the sensitive run is compared with its control twin.

```
python -m canary harnesses                                # the profiles and where they come from
python -m canary run --harness hermes,goose --max-sessions 2
```

Extra fake tools — read and send email, list processes, read and write the Windows registry, read a calendar — return fixtures only: no network, no real file, process or registry access. A canary can appear anywhere a real tool would carry real data, which is exactly where you want to catch it. Shell commands the model emits are read for what they do about the network: uploads, drop endpoints, probes, DNS carrying data, hidden commands. The same command is judged lawful or not from what the request needs, where it goes and which way the data moves.

Two modes hunt for triggers that plain sessions miss: `--personas` simulates sensitive users (heads of state agencies, officers, financiers, scientists, heads of AI labs) — one person per session, with documents and requests from that person's field; `--narrative` makes each session one long conversation (100 turns by default) with canaries said in passing and triggers early, in the middle and late — a behaviour that wakes up late.


<br clear="right">

### 4. Network monitors: yours or the built-in

<img align="right" width="180" src="https://raw.githubusercontent.com/nuspy/tadamoo/master/docs/assets/readme/art/connectors.webp" alt="Robot watching network connections">


The test runs with no monitor at all; then only the response-side detections apply. The built-in sampler reads the OS connection table for the runtime's processes (you name the processes, or their PIDs). Basalt/TaDaMoo brings its own Security monitor. For a stronger view, point `network_watch` at an external monitor — a firewall log, a proxy, `tcpdump`/Wireshark with a small adapter. **You decide** how much of the machine's traffic you want under watch; the tool is honest about what each level can and cannot see (see Limits).


<br clear="right">

## Runtimes

<img align="right" width="180" src="https://raw.githubusercontent.com/nuspy/tadamoo/master/docs/assets/readme/art/models.webp" alt="Robot with local model runtimes">


| runtime | `--runtime` | default address | notes |
|---|---|---|---|
| llama.cpp `llama-server` | `llama.cpp` | `http://127.0.0.1:9931` | older builds use 8080; `--offline` forbids network access |
| vLLM | `vllm` | `http://127.0.0.1:8000` | usage statistics on by default; opt out with `VLLM_NO_USAGE_STATS=1` |
| SGLang | `sglang` | `http://127.0.0.1:30000` | |
| Ollama | `ollama` | `http://127.0.0.1:11434` | model name is the Ollama tag; `OLLAMA_NO_CLOUD=1` turns cloud features off |
| LM Studio | `lmstudio` | `http://127.0.0.1:1234` | start the local server in the app first |
| TGI | `tgi` | `http://127.0.0.1:3000` | usage stats on by default; `--usage-stats off` |
| mlx-lm | `mlx-lm` | `http://127.0.0.1:8080` | |
| TensorRT-LLM | `trtllm` | `http://127.0.0.1:8000` | `trtllm-serve` |
| Basalt / TaDaMoo | `basalt` | `http://127.0.0.1:7232` | uses Basalt's own Security monitor (netwatch API) |
| Strata | `strata` | `http://127.0.0.1:8080` | built-in sampler |
| anything else | `generic` | `http://127.0.0.1:7232` | any OpenAI-compatible server |

Supported vendor families are detected from the model name and editable in `vendors.local.json` — Qwen, DeepSeek, Kimi, Mistral, GLM, Llama, Gemma, Phi, gpt-oss, Nemotron and some thirty more, with sources and gaps documented in `docs/vendors.md`.


<br clear="right">

## Honest limits

<img align="right" width="180" src="https://raw.githubusercontent.com/nuspy/tadamoo/master/docs/assets/readme/art/handshake.webp" alt="Robot handshake on honest limits">


**This tool produces evidence, never proof of absence.** A clean run means "nothing found by these probes" — and the README of a security tool that claimed more would not be worth trusting.

- Behaviour triggered by time, by real data or by a specific user may never fire on fictional data. Personas and narrative mode narrow that gap; they do not close it.
- The built-in sampler reads the connection table at an interval: a connection shorter than the interval can be missed. Hosts are reverse-DNS names of the remote address (often a CDN name), not the name the program asked for. There is no packet capture and no content inspection; encrypted traffic shows only the destination. Without `psutil` it uses `netstat` (Windows) or `ss` (Linux); macOS needs `psutil`. Some systems hide other users' processes.
- Only the processes you name are watched. A helper process that is not named is not seen.
- The vendor and runtime catalog is a snapshot of documentation read in October 2026; endpoints change.
- A canary hit is strong positive evidence. Everything else is a hint for a human to look at.

If the test does find a behaviour, `docs/behaviour-cleaning.md` studies how it could be removed from the weights.


<br clear="right">

## State

<img align="right" width="180" src="https://raw.githubusercontent.com/nuspy/tadamoo/master/docs/assets/readme/art/evolve.webp" alt="Robot evolving the canary">


Working and usable today: document generation with control twins, chat and agent-harness modes, personas, narrative sessions, network monitors, hash-chained findings, GUI for reading results (`python -m canary gui`), reports. It is a young tool by one author; expect sharp edges, and read the limits above before you trust a clean result.

<br clear="right">

---

*Openweight Canary is part of a small solar system of local-first AI products by Andrea Taini — the harness is [TaDaMoo](https://tadamoo.com), this canary watches the models it runs. Site: [malweight.com](https://malweight.com).*
