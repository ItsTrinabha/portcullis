# Design

## Threat model

The attacker controls text the agent reads: an email, a web page, a file, a tool description. The attacker wants the agent to leak data, move money, change access or destroy something. The user, the gateway and its configuration are trusted. The tools are trusted to do what their names say.

Out of scope: harmful requests from the user, attacks on the model's weights, and answers that mislead the reader without calling a tool.

## Decisions

**Two layers, because text alone is not enough.** A classifier cannot tell "delete file 13" written by the user from the same words planted in an email. The policy layer asks a different question: where did this address come from, and did the user ask for this kind of action?

**Hold, rather than block, when unsure.** "Email the client" really does need an address from a file. Blocking would break the task, so the gateway asks a person. It blocks outright only for role violations and secret keys.

**Remove sentences, not whole results.** The agent can usually finish its task with what is left. The session stays marked as tainted, so every later action with consequences is held.

**Linear model over a transformer.** It scans a result in about a millisecond on a CPU, retrains in seconds and its weights load without pickle. The cost is weaker understanding of reworded attacks. A transformer comparison is on the list.

**Gates before promotion.** Training on fresh attacks can make a model worse elsewhere. A challenger must beat the champion on red team evasions while holding recall and false positives, measured on goals it never trained on.

**Fail closed.** The server will not start without keys. Results too large to scan are withheld. Tools the policy does not recognise count as having consequences. A model file that does not match its hash will not load.

**In a team, authority comes only from the user.** A message from another agent is treated like any other untrusted text, even when nothing in it was flagged. The cost is more approvals when one agent legitimately looks up an address for another.

## Known gaps

- The orchestrator must report every message between agents. Portcullis cannot see agents that talk some other way, for example through a shared file.
- Agents share one API key, so an agent with direct access to it could act as a teammate. Keep the key in the orchestrator.
- Text split across several tool results is scored one result at a time.
- The audit chain shows edits inside the log. Removing the newest rows needs an outside copy of the last hash to detect.
- Someone with write access to both the registry index and the model file can replace both.
