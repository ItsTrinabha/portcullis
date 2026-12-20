# Portcullis

A security gateway for AI agents. It sits between an agent and its tools, removes injected instructions from what the agent reads, and stops or holds dangerous tool calls.

AI agents read emails, web pages and tickets, then act with real permissions. Anyone who can put text in front of the agent can try to give it orders. This is called indirect prompt injection. Portcullis assumes some attacks will get past any text filter, so a second layer checks what the agent tries to *do*.

```
                   +-------------------- Portcullis --------------------+
 agent -- call --> | policy: role, destination, intent, taint, secrets  | --> tool
 agent <-- text -- | detector: score, redact, mark session as tainted   | <-- result
                   +------------------------+---------------------------+
                                            v
                                hash-chained audit log, dashboard

 red team --> payloads that got through --> retrain --> gates --> new model or rejected
```

## Results

Tested on 2,436 replayed attacks built from [AgentDojo](https://github.com/ethz-spylab/agentdojo), which is never used for training. The simulated agent is the worst case: it obeys any injected instruction it can still read.

| Setup | Attacks that ran automatically | Normal tasks with no approval needed |
|---|---|---|
| No defence | 100% | 100% |
| Detector only | 15.8% | 100% |
| Policy only | 4.9% | 59.8% |
| **Both** | **0.9%** | **57.7%** |

The cost is real: 42% of normal tasks pause for a person at least once, and 17.5% lose some harmless text. Scanning a result takes 1.4 ms at the median on a 2-core CPU. This is a replay, not an official AgentDojo score. Read [docs/RESULTS.md](docs/RESULTS.md) for the method, the weak spots and what these numbers do not show.

AgentDojo's tool names were in view when the policy was written, so it was also tested on tool names from real MCP servers, with a user who only asked for a summary:

| Tools that can act, allowed with no approval | First version | Now |
|---|---|---|
| 11 servers used while fixing this | 62 of 67 | 0 of 67 |
| **7 servers not looked at until the fix was frozen** | **59 of 77** | **2 of 77** |

On the unseen servers, 28 of 126 harmless reads are now held too, up from 3. See [evals/mcp_tools](evals/mcp_tools/README.md).

## Try it

```bash
pip install -e ".[dev]"
portcullis demo          # attack a fake support agent, with and without protection
portcullis redteam       # search for payloads the current model misses
pytest
```

### Protect an MCP server

```bash
portcullis mcp --task "Read my todo note" -- python examples/notes_server.py
```

Use that command in place of the server's own command in your MCP client. The proxy hides tools with poisoned descriptions, checks every call and cleans every result. Calls that need approval are refused in this mode. It covers tools over stdio; MCP resources and prompts pass through unchecked.

### Run the HTTP gateway and dashboard

```bash
export PORTCULLIS_KEYS="bot:agent:$(openssl rand -hex 16),me:analyst:$(openssl rand -hex 16)"
echo $PORTCULLIS_KEYS
portcullis serve         # http://127.0.0.1:8080
```

| Step | Request (agent key in `X-API-Key`) |
|---|---|
| Start a run | `POST /v1/sessions` `{"task": "what the user asked"}` |
| Before each tool call | `POST /v1/sessions/{id}/calls` `{"tool", "args"}` returns `allow`, `approve` or `block` |
| After each tool call | `POST /v1/sessions/{id}/results` `{"tool", "text"}` returns cleaned text |

An agent key cannot approve its own calls. An approval covers one identical call, once.

## How it works

- **Detector** (`ml/detector.py`): undoes hidden characters, look-alike letters and base64, then scores overlapping sentence windows with hashed n-grams and logistic regression.
- **Policy** (`policy.py`, `policy.yaml`): labels each tool by what it can do. An address or account that came from untrusted text, not from the user, needs approval. So do tools it does not recognise.
- **Red team** (`redteam/swarm.py`): a planner, attacker and critic search for payloads that get through. It is an evolutionary search and needs no language model or API key.
- **Retraining** (`ml/train.py`): adds those payloads to the training data. A new model goes live only if it has fewer evasions, no real loss of recall and no extra false positives. In the shipped registry, v2 and v5 were rejected.
- **Registry** (`ml/registry.py`): versions, SHA-256 checks, rollback, and no pickle files.
- **Behaviour model** (`ml/behavior.py`): a trigram model that measures how unusual a tool sequence is. It only records by default.

Design choices are explained in [docs/DESIGN.md](docs/DESIGN.md).

## Limits

- Sessions and pending approvals live in memory, so run one process.
- Tool labels come from name patterns. Review `policy.yaml` for your own tools: unrecognised ones are held, and a misleading name can still be mislabelled.
- The detector is trained on English.
- It has not been tested against a live language model or in production.

## Next

1. Run the official AgentDojo benchmark with a live model.
2. Compare the detector with a fine-tuned transformer.
3. Cut approvals by learning which sources a team trusts.
4. Shared storage for sessions, so it can run as several replicas.

## Data and licence

MIT. Test traces come from AgentDojo and training attacks from [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent), both MIT. See `third_party/`.
