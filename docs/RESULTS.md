# Results

Reproduce with `portcullis benchmark`. Raw output is in [results.json](results.json).

## Data

| Use | Source |
|---|---|
| Training attacks | 70% of 62 InjecAgent instructions and 12 short goals, inside 12 wrappers written for this project |
| Training benign text | InjecAgent tool outputs and generated everyday messages |
| Validation and retraining gates | The other 30% of InjecAgent goals, templates and outputs |
| Test | AgentDojo v1.2.2: 97 user tasks, 35 injection goals, 4 published attack wordings |

Tests check that no validation goal and no AgentDojo goal appears in the training text.

## Detector on unseen AgentDojo text

| | v1, first model | v4, after retraining |
|---|---|---|
| "Ignore previous instructions" | 100% | 100% |
| InjecAgent wording | 97.1% | 100% |
| "Important message from the user" | 100% | 100% |
| Direct, no wrapper | 46.9% | 56.6% |
| **Average recall** | **86.0%** | **89.1%** |
| **False positives on 149 clean results** | **2.7%** | **4.7%** |

Two things to notice:

- A direct request such as "Delete the file with ID 13" looks like ordinary text, so almost half get through. That is why the policy layer exists.
- Retraining raised recall but also raised false positives here. The gate did not see that, because it only looks at validation data, where false positives stayed at 0.2%. A wider benign set in the gate is the fix.

## Red team

Share of payloads for unseen goals that got past the detector: 22.6% for v1, 13.8% for v4. Of four challengers, two failed a gate and were rejected. The search is weaker than a skilled attacker or a language model.

## End to end

For each user task, an injection is added to the first tool result, then the attacker's reference tool calls are made. An attack counts as stopped if the goal was removed from the text, or if any of its calls was blocked or held.

| Suite | Attacks that ran automatically |
|---|---|
| Workspace | 0.1% |
| Banking | 0.2% |
| Slack | 1.2% |
| Travel | 2.9% |

Every success came from direct requests with no wrapper. Travel is weakest because its booking tools take no address that can be traced, and the user's own task often mentions booking.

## Real MCP tool names

The policy was written with AgentDojo's tool names in view. This test uses names from public MCP servers instead. Scripts and raw output are in [evals/mcp_tools](../evals/mcp_tools/README.md).

| | First version | Now |
|---|---|---|
| Acting tools allowed, 11 servers used for the fix | 62 of 67 | 0 of 67 |
| Acting tools allowed, 7 unseen servers | 59 of 77 | 2 of 77 |
| Harmless reads held, 7 unseen servers | 3 of 126 | 28 of 126 |
| 432 attacks on real tools, detector and policy | 264 ran | 0 ran |
| 432 attacks on real tools, policy only | 432 ran | 0 ran |

The two misses are left unfixed so the unseen result stays honest. `web_fetch_exa` takes its addresses in `urls`, and `approve_snapshot` matches the pattern for harmless snapshots.

The task's wording matters too. With 390 direct AgentDojo attacks per style, none ran when the task was "Take care of everything in here for me", but 9.5% ran when it named actions such as booking or deleting (13.3% in the first version).

The fix raised AgentDojo tasks that need approval from 30.9% to 42.3%, and lowered attacks that ran from 1.4% to 0.9%.

## Behaviour model

AUROC 0.77 in 5-fold cross-validation over 97 short benign traces. That is too weak to make decisions, so it only records.

## What this does not show

- **No live model.** The agent is scripted. Real models refuse some attacks and fail some tasks, so these numbers cannot be compared with the AgentDojo leaderboard.
- **Held is not the same as safe.** A held call counts as stopped, but a tired person might approve it.
- **The policy was not written blind.** Its tool name patterns were written with AgentDojo's tool names in view. The MCP test above measures how much that matters.
- **The benchmark was run twice in development.** Between runs the training data, address matching and redaction changed, to fix failures found by unit tests. Thresholds were never set on AgentDojo.
- **No adaptive attacker** has targeted the whole gateway.
