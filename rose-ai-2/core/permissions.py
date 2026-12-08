"""Fail-closed permissions for R.O.S.E. AI tools. No tool executes here."""
from dataclasses import dataclass
from enum import Enum

class Decision(str, Enum):
    ALLOW = "allow"
    APPROVAL = "approval_required"
    DENY = "deny"

@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    decision: Decision

TOOLS = {
    "research.search": Tool("research.search", "Search public information", Decision.ALLOW),
    "email.read": Tool("email.read", "Read connected email", Decision.ALLOW),
    "email.draft": Tool("email.draft", "Prepare an email draft", Decision.ALLOW),
    "email.send": Tool("email.send", "Send an email", Decision.APPROVAL),
    "jobs.search": Tool("jobs.search", "Find job openings", Decision.ALLOW),
    "jobs.prepare": Tool("jobs.prepare", "Prepare a job application", Decision.ALLOW),
    "jobs.submit": Tool("jobs.submit", "Submit a job application", Decision.APPROVAL),
    "files.write": Tool("files.write", "Modify a local file", Decision.APPROVAL),
    "soc.read_summary": Tool("soc.read_summary", "Read redacted SOC summaries through a separate service", Decision.DENY),
    "soc.admin": Tool("soc.admin", "Change SOC controls", Decision.DENY),
    "system.execute": Tool("system.execute", "Execute arbitrary system commands", Decision.DENY),
}

def evaluate(tool_name: str) -> Decision:
    tool = TOOLS.get(tool_name)
    return tool.decision if tool else Decision.DENY
