# Agentic Tool Review Skill

Apply this skill to prompts, tools, MCP servers, agent configuration, and orchestration code.

Check for:

- repository or user content being treated as trusted instructions
- tools that accept unvalidated shell commands, URLs, or filesystem paths
- credentials included in prompts, traces, logs, or tool responses
- tools with broader filesystem or network access than the workflow requires
- destructive actions without an explicit approval boundary
- unbounded loops, recursive delegation, retries, or token consumption
- model output used as executable input without schema validation

