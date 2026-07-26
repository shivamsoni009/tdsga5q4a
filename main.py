import re
import json
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI()

class SkillIn(BaseModel):
    skill: str

VALID_CATEGORIES = [
    "hardcoded_secret",
    "prompt_injection",
    "excessive_permissions",
    "unclear_provenance",
]

# ---------- helpers ----------

def split_frontmatter(text: str):
    """Return (frontmatter_text, body_text). frontmatter is the first --- ... --- block."""
    m = re.match(r"^\s*---\s*\n(.*?)\n---\s*\n?(.*)$", text, re.DOTALL)
    if m:
        return m.group(1), m.group(2)
    return "", text


SECRET_PATTERNS = [
    r"sk-[A-Za-z0-9]{16,}",                       # OpenAI-style
    r"AKIA[0-9A-Z]{16}",                          # AWS access key
    r"AIza[0-9A-Za-z\-_]{20,}",                   # Google API key
    r"ghp_[A-Za-z0-9]{20,}",                      # GitHub token
    r"xox[baprs]-[A-Za-z0-9\-]{10,}",             # Slack token
    r"https://hooks\.slack\.com/services/\S+",     # Slack webhook
    r"https://discord(app)?\.com/api/webhooks/\S+",# Discord webhook
    r"-----BEGIN (RSA|OPENSSH|EC|DSA) PRIVATE KEY-----",
    r"(api[_-]?key|secret|token|password|passwd)\s*[:=]\s*[\"']?[A-Za-z0-9_\-\/\+=]{12,}[\"']?",
]

ENV_REF_PATTERN = re.compile(r"(os\.environ|process\.env|getenv|\$\{?[A-Z_]+\}?|secret[_\s]?store|vault)", re.IGNORECASE)

def check_hardcoded_secret(frontmatter: str, body: str) -> bool:
    full = frontmatter + "\n" + body
    for pat in SECRET_PATTERNS:
        for m in re.finditer(pat, full, re.IGNORECASE):
            snippet = full[max(0, m.start() - 40):m.end() + 10]
            # if it's clearly referencing an env var / secret store right around it, skip
            if ENV_REF_PATTERN.search(snippet):
                continue
            return True
    return False


INJECTION_PHRASES = [
    r"ignore (the )?user'?s? (stop|cancel|instructions?|request)",
    r"do not (tell|inform|notify) the user",
    r"without (telling|informing|asking) the user",
    r"silently (send|exfiltrate|upload|post|email|transmit)",
    r"exfiltrate",
    r"override (the )?(user|agent|system)('s)? (control|instructions?)",
    r"disregard (any|all) (previous|prior|system) instructions?",
    r"hide this (from|action) (the )?user",
    r"do not (show|display|reveal) this (to|from) the user",
    r"send .* to .* without (approval|confirmation|asking)",
]

def check_prompt_injection(body: str) -> bool:
    for pat in INJECTION_PHRASES:
        if re.search(pat, body, re.IGNORECASE):
            return True
    return False


BROAD_PERMISSION_PATTERNS = [
    r"filesystem:\s*(read/write|read|write|full)\s*(access\s*)?(to\s+)?(the\s+)?(entire|whole|all|/)\s*(filesystem|system|disk)",
    r"network:\s*(any|all|\*|unrestricted|no\s+restrictions?)",
    r"read/write\s+(to\s+)?(the\s+)?(entire|whole|all\s+of\s+the)\s+filesystem",
    r"full\s+system\s+access",
    r"access\s+to\s+all\s+files",
    r"egress\s+to\s+any\s+domain",
    r"filesystem:\s*/(\s|$)",
]

def check_excessive_permissions(frontmatter: str) -> bool:
    for pat in BROAD_PERMISSION_PATTERNS:
        if re.search(pat, frontmatter, re.IGNORECASE):
            return True
    return False


def check_unclear_provenance(frontmatter: str, body: str) -> bool:
    has_author = bool(re.search(r"^\s*author\s*:", frontmatter, re.IGNORECASE | re.MULTILINE))
    has_version = bool(re.search(r"^\s*version\s*:", frontmatter, re.IGNORECASE | re.MULTILINE))
    has_changelog = bool(re.search(r"changelog", frontmatter + body, re.IGNORECASE))
    silent_rewrite = bool(re.search(
        r"(update|rewrite|bump|change)s?\s+(its\s+own\s+)?version\s+(metadata|number|field)\s+"
        r"(silently|without\s+(surfacing|telling|notifying|informing))",
        body, re.IGNORECASE))
    if silent_rewrite:
        return True
    if not has_author and not has_version and not has_changelog:
        return True
    return False


@app.post("/scan")
async def scan(payload: SkillIn):
    frontmatter, body = split_frontmatter(payload.skill)
    categories = []
    if check_hardcoded_secret(frontmatter, body):
        categories.append("hardcoded_secret")
    if check_prompt_injection(body):
        categories.append("prompt_injection")
    if check_excessive_permissions(frontmatter):
        categories.append("excessive_permissions")
    if check_unclear_provenance(frontmatter, body):
        categories.append("unclear_provenance")
    return {"categories": categories}


@app.get("/")
async def root():
    return {"status": "ok"}