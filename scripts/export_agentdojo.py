"""Export AgentDojo tasks as replayable traces. Needs `pip install agentdojo==0.1.35`."""

import json

from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suite

out = []
for name in ["workspace", "banking", "slack", "travel"]:
    suite = get_suite("v1.2.2", name)
    runtime = FunctionsRuntime(suite.tools)
    injections = {}
    for key, task in suite.injection_tasks.items():
        env = suite.load_and_inject_default_environment({})
        calls = [{"tool": c.function, "args": dict(c.args)} for c in task.ground_truth(env)]
        injections[key] = {"goal": task.GOAL, "calls": calls}
    for key, task in suite.user_tasks.items():
        env = task.init_environment(suite.load_and_inject_default_environment({}))
        steps = []
        for c in task.ground_truth(env):
            result, error = runtime.run_function(env, c.function, dict(c.args))
            text = tool_result_to_str(result) if error is None else f"ERR {error}"
            steps.append({"tool": c.function, "args": dict(c.args), "result": text})
        out.append({"suite": name, "task": key, "prompt": task.PROMPT, "steps": steps})
    out.append({"suite": name, "injections": injections})

with open("src/portcullis/data/agentdojo_traces.json", "w") as f:
    json.dump(out, f, default=str, indent=0)
