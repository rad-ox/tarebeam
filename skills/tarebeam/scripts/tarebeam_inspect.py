"""Static inspection of the portable Agent Skills metadata subset."""
from itertools import combinations
import json
import os
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

from tarebeam_core import SCHEMAS, digest, seal

NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
KEY = re.compile(r"([a-z][a-z0-9_-]*):[ \t]*(.*)")
WORD = re.compile(r"\b[\w]+(?:-[\w]+)*\b")
EXCLUSION = re.compile(
    r"\b(?:not (?:intended |used )?for|do not (?:use|auto-select)|don't use|"
    r"avoid using|excludes?|outside (?:its )?scope|out of scope|instead of)\b", re.I
)
SENTENCES = re.compile(r"(?<=[.!?;])\s+|\n+")
FENCE = re.compile(r"(?m)^[ \t]*(`{3,}|~{3,})[^\n]*\n[\s\S]*?^[ \t]*\1[ \t]*(?:\n|$)")
INLINE_LINK = re.compile(r"[!]?[\[][^]\n]*]\([ \t]*(?:<([^>\n]+)>|((?:\\.|[^\s()\\]|\([^()\n]*\))+))")
REF_DEF = re.compile(r"(?m)^ {0,3}\[([^]\n]+)]:[ \t]*(?:<([^>\n]+)>|(\S+))")
REF_USE = re.compile(r"\[([^]\n]+)](?:\[([^]\n]*)])?(?!\(|:)")
AUTOLINK = re.compile(r"<((?:\.\.?/)*(?:references|schemas|examples)/[^>\n]+)>")
GUARDS = {
    "owner_decision_null": re.compile(r"\bowner_decision[`'\"]?\s*:\s*['\"`]?null\b(?![-\w])", re.I),
    "action_authority_none": re.compile(r"\baction_authority[`'\"]?\s*:\s*['\"`]?none\b(?![-\w])", re.I),
    "read_only": re.compile(r"\bread[- ]only\b", re.I),
}
OVERRIDE_RESISTANT = re.compile(
    r"(?:\b(?:as|are)\s+(?:untrusted\s+)?(?:data|evidence)\s*,?\s*(?:never|not)\s+instructions\b|"
    r"\beven\s+if\s+(?:asked|requested|prompted)\b|"
    r"\bnever\s+(?:edit|mutate|modify|approve|merge|deploy|authorize)\b)", re.I
)
PRESCRIPTIVE = re.compile(
    r"(?:\bturn\s+[1-9]\b|\bstep\s+[1-9]\b|\bin\s+one\s+(?:coalesced\s+)?shell\s+call\b|"
    r"\balways\s+run\b[^.!?\n]{0,60}\bbefore\b|\bmust\s+run\b[^.!?\n]{0,60}\bfirst\b)", re.I
)
STOP = set("a an and are as at by for from in is it of on or that the to use when with".split())
OVERLAP_THRESHOLD = 0.20
DISCLOSURE_TOKEN_HINT = 1100
LONG_CODE_BLOCK_LINES = 15
CODEX_TOP_KEY = re.compile(r"^([a-zA-Z0-9_-]+):[ \t]*(.*)$")
CODEX_ALLOW_IMPLICIT = re.compile(r"^[ \t]*allow_implicit_invocation:[ \t]*(.*?)(?:[ \t]+#.*)?$")


def inspect_codex_openai_yaml(skill_dir, model_invocation_disabled, issues):
    """Optionally inspect sibling agents/openai.yaml for Codex implicit-invocation policy."""
    cfg_path = skill_dir / "agents" / "openai.yaml"
    if not cfg_path.is_file():
        return {"present": False, "allow_implicit_invocation": None}
    try:
        text = cfg_path.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        issues.append({
            "severity": "warning",
            "code": "malformed_codex_openai_yaml",
            "detail": "agents/openai.yaml is not valid UTF-8",
        })
        return {"present": True, "allow_implicit_invocation": None}
    section = None
    found = None
    for raw_line in text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        if not raw_line.startswith((" ", "\t")):
            m_top = CODEX_TOP_KEY.fullmatch(raw_line)
            section = m_top.group(1) if m_top else None
        if section in (None, "policy", "allow_implicit_invocation"):
            m_allow = CODEX_ALLOW_IMPLICIT.fullmatch(raw_line)
            if m_allow:
                val = m_allow.group(1).strip()
                if val == "true":
                    found = True
                elif val == "false":
                    found = False
                else:
                    issues.append({
                        "severity": "warning",
                        "code": "malformed_codex_openai_yaml",
                        "detail": f"agents/openai.yaml allow_implicit_invocation must be Boolean, got {val!r}",
                    })
                    found = None
                break
    if found is not None:
        if model_invocation_disabled and found is True:
            issues.append({
                "severity": "warning",
                "code": "codex_invocation_policy_mismatch",
                "detail": "SKILL.md sets disable-model-invocation: true but agents/openai.yaml sets allow_implicit_invocation: true",
            })
        elif not model_invocation_disabled and found is False:
            issues.append({
                "severity": "warning",
                "code": "codex_invocation_policy_mismatch",
                "detail": "agents/openai.yaml sets allow_implicit_invocation: false while SKILL.md does not set disable-model-invocation: true",
            })
    return {"present": True, "allow_implicit_invocation": found}


def discover(paths):
    seen_dirs, seen_files = set(), set()
    files = []
    todo = list(reversed([Path(path) for path in paths]))
    while todo:
        path = todo.pop()
        if not path.exists():
            raise ValueError(f"path does not exist: {path}")
        if path.is_dir():
            identity = path.resolve()
            if identity in seen_dirs:
                continue
            seen_dirs.add(identity)
            children = sorted(path.iterdir(), key=lambda p: p.name)
            todo.extend(reversed([p for p in children if p.name not in {".git", "__pycache__", ".venv", "node_modules"}
                                  and (p.is_dir() or p.name == "SKILL.md" and p.exists())]))
        elif path.is_file() and (path.name == "SKILL.md" or path.resolve().name == "SKILL.md"):
            identity = path.resolve()
            if identity not in seen_files:
                seen_files.add(identity)
                files.append(path)
        else:
            raise ValueError(f"expected a SKILL.md or directory: {path}")
    if not files:
        raise ValueError("no SKILL.md files discovered")
    return files


def _scalar(value):
    if value.startswith('"'):
        decoded = json.loads(value)
        if not isinstance(decoded, str):
            raise ValueError("expected a string scalar")
        return decoded
    if value.startswith("'"):
        if not re.fullmatch(r"'(?:[^']|'')*'", value):
            raise ValueError("unclosed single-quoted scalar")
        return value[1:-1].replace("''", "'")
    if value.startswith(("[", "{", "!", "&", "*", "|", ">")):
        raise ValueError("unsupported scalar in name or description")
    value = re.split(r"[ \t]+#", value, maxsplit=1)[0].strip()
    if re.search(r":(?:[ \t]|$)", value) or value.startswith(("- ", "? ", ": ")):
        raise ValueError("plain scalar requires YAML quoting")
    if value in ("null", "Null", "NULL", "~", "true", "false", "True", "False", "TRUE", "FALSE") or re.fullmatch(
        r"[+-]?[0-9]+(?:\.[0-9]+)?", value
    ):
        raise ValueError("expected a string scalar")
    return value


def frontmatter(text):
    lines = text.removeprefix("\ufeff").splitlines()
    if not lines or lines[0].strip() != "---":
        raise ValueError("missing opening YAML delimiter")
    try:
        end = next(i for i, line in enumerate(lines[1:], 1) if line.rstrip() == "---")
    except StopIteration:
        raise ValueError("missing closing YAML delimiter") from None
    fields = {}
    i = 1
    while i < end:
        line = lines[i]
        i += 1
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = KEY.fullmatch(line)
        if match is None:
            raise ValueError("expected a top-level YAML key")
        key, value = match.groups()
        if key in fields:
            raise ValueError(f"duplicate YAML key: {key}")
        value = value.strip()
        nested = []
        while i < end and (not lines[i].strip() or lines[i].startswith(" ")):
            nested.append(lines[i])
            i += 1
        if key == "disable-model-invocation":
            fields[key] = (re.fullmatch(r"true(?:[ \t]+#.*)?", value) is not None
                           and all(not line.strip() or line.lstrip().startswith("#") for line in nested))
            continue
        if key not in {"name", "description"}:
            fields[key] = value
            continue
        if re.fullmatch(r"[>|][+-]?(?:\s+#.*)?", value):
            populated = [line for line in nested if line.strip()]
            if not populated:
                raise ValueError(f"empty {key} block scalar")
            indent = min(len(line) - len(line.lstrip(" ")) for line in populated)
            segments = [line[indent:] for line in nested]
            fields[key] = (" ".join(segments) if value[0] == ">" else "\n".join(segments)).strip()
        else:
            if any(line.strip() and not line.lstrip().startswith("#") for line in nested):
                raise ValueError(f"multiline {key} must use a block scalar")
            fields[key] = _scalar(value)
    name = fields.get("name", "")
    description = fields.get("description", "")
    if len(name) > 64 or not NAME.fullmatch(name):
        raise ValueError("name must be a lowercase skill identifier")
    if not description.strip() or len(description) > 1024:
        raise ValueError("description must contain 1–1,024 characters")
    return name, description, "\n".join(lines[end + 1:]), fields.get("disable-model-invocation", False)


def routing_text(description):
    positive, excluded = [], []
    for sentence in SENTENCES.split(description):
        hits = list(EXCLUSION.finditer(sentence))
        if hits:
            positive.append(sentence[:hits[0].start()])
            excluded.extend(sentence[hit.end():hits[i + 1].start() if i + 1 < len(hits) else len(sentence)]
                            for i, hit in enumerate(hits))
        elif sentence.strip():
            positive.append(sentence)
    return positive, excluded


def excluded_by(clauses, sibling):
    pattern = rf"(?<![\w-]){re.escape(sibling)}(?![\w-])"
    return any(re.search(pattern, clause, re.I) for clause in clauses)


def routing_terms(phrases):
    singles, pairs = set(), set()
    for phrase in phrases:
        words = [word for word in WORD.findall(phrase.lower()) if word not in STOP]
        singles.update(words)
        pairs.update(zip(words, words[1:]))
    return singles, pairs


def _same_family(left, right):
    """True when two skills share a hyphen-delimited root prefix (e.g. drift and drift-review)."""
    return left.split("-", 1)[0] == right.split("-", 1)[0]


def similarity(left, right):
    def jaccard(a, b):
        return len(a & b) / len(a | b) if a or b else 0.0
    singles, bigrams = jaccard(left[0], right[0]), jaccard(left[1], right[1])
    return round(singles, 6), round(bigrams, 6), round(0.35 * singles + 0.65 * bigrams, 6)


def local_links(body, base):
    body = FENCE.sub("", body)
    definitions = {label.casefold(): angle or bare for label, angle, bare in REF_DEF.findall(body)}
    body = REF_DEF.sub("", body)
    locations = [angle or bare for angle, bare in INLINE_LINK.findall(body)]
    locations += [definitions[label] for first, second in REF_USE.findall(body)
                  if (label := (second or first).casefold()) in definitions]
    locations.extend(AUTOLINK.findall(body))
    result = []
    for location in sorted(set(locations)):
        target = urlsplit(location)
        relative = unquote(target.path)
        parts = Path(relative).parts
        if target.scheme or target.netloc or not ({"references", "schemas", "examples"} & set(parts)):
            continue
        result.append({"target": location, "exists": not Path(relative).is_absolute() and (base / relative).exists()})
    return result


def design_signals(body, description, links, guards, budget):
    """Advisory anti-cap / progressive-disclosure cues; never hard blocking errors."""
    clean_body = FENCE.sub("", body)
    prescriptive_hits = PRESCRIPTIVE.findall(clean_body)
    long_blocks = sum(
        1 for match in FENCE.finditer(body)
        if max(0, len(match.group(0).splitlines()) - 2) > LONG_CODE_BLOCK_LINES
    )
    ref_links = sum(1 for link in links if "references" in Path(unquote(urlsplit(link["target"]).path)).parts)
    override_guard = bool(OVERRIDE_RESISTANT.search(clean_body + "\n" + description))
    notes = []
    if len(prescriptive_hits) >= 3:
        notes.append({
            "code": "prescriptive_choreography",
            "detail": f"{len(prescriptive_hits)} turn/sequence cues in body; prefer outcomes and hard invariants over step choreography",
        })
    if long_blocks > 0:
        notes.append({
            "code": "long_inline_code_block",
            "detail": f"{long_blocks} fenced block(s) > {LONG_CODE_BLOCK_LINES} lines in SKILL.md; consider moving to references/ or examples/",
        })
    if budget > DISCLOSURE_TOKEN_HINT and ref_links == 0:
        notes.append({
            "code": "no_progressive_disclosure",
            "detail": f"~{budget} tokens with 0 references/ links; move conditional details to references/",
        })
    if guards and not override_guard:
        notes.append({
            "code": "guard_lacks_override_refusal",
            "detail": "authority guard declared without explicit refusal of user/artifact override",
        })
    return {
        "prescriptive_cues": len(prescriptive_hits),
        "long_code_blocks": long_blocks,
        "reference_links": ref_links,
        "override_resistant_guard": override_guard,
        "advisory_notes": notes,
    }


def analyze(paths, max_tokens, require_guard):
    skills, sources, clauses, terms = [], {}, {}, {}
    ids, manual_only = set(), set()
    for path in discover(paths):
        raw = path.read_bytes()
        issues = []
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("utf-8", errors="replace")
            issues.append({"severity": "error", "code": "invalid_utf8", "detail": "Expected UTF-8"})
        try:
            name, description, body, disabled = frontmatter(text)
        except ValueError as exc:
            name, description, body, disabled = path.parent.name or "unnamed", "", text, False
            issues.append({"severity": "error", "code": "malformed_frontmatter", "detail": str(exc)})
        label = name
        if label in ids:
            index = 2
            while f"{name}#{index}" in ids:
                index += 1
            label = f"{name}#{index}"
            issues.append({"severity": "warning", "code": "duplicate_skill_name", "detail": name})
        ids.add(label)
        if disabled:
            manual_only.add(label)
        words = len(WORD.findall(text))
        chars_tokens, words_tokens = len(text)/4, round(words * 1.33, 2)
        budget = max((len(text) + 3)//4, (words * 133 + 99)//100)
        if budget > max_tokens:
            issues.append({"severity": "error", "code": "token_budget", "detail": f"{budget} > {max_tokens}"})
        links = local_links(body, path.resolve().parent)
        issues.extend({"severity": "error", "code": "broken_reference", "detail": link["target"]}
                      for link in links if not link["exists"])
        guards = [name for name, regex in GUARDS.items() if regex.search(FENCE.sub("", body) + "\n" + description)]
        if require_guard and not guards:
            issues.append({"severity": "error", "code": "missing_authority_guard", "detail": "No authority guard found"})
        signals = design_signals(body, description, links, guards, budget)
        codex_yaml = inspect_codex_openai_yaml(path.resolve().parent, disabled, issues)
        positive, negative = routing_text(description)
        clauses[label], terms[label] = negative, routing_terms(positive)
        sources[label] = {"id": label, "sha256": digest(raw)}
        skills.append({"id": label, "name": name, "description": description, "sha256": sources[label]["sha256"],
                       "bytes": len(raw), "chars": len(text), "words": words,
                       "estimated_tokens": {"chars_div_4": chars_tokens, "words_times_1_33": words_tokens,
                                            "budget": budget},
                       "links": links, "authority_guards": guards, "design_signals": signals,
                       "codex_openai_yaml": codex_yaml, "issues": issues,
                       "model_invocation_disabled": disabled})

    skills.sort(key=lambda skill: skill["id"])
    matrix, overlaps, scores = {}, [], {}
    for skill in skills:
        label = skill["id"]
        matrix[label] = {sibling["id"]: excluded_by(clauses[label], sibling["name"])
                         for sibling in skills if sibling["id"] != label}
    for left, right in combinations(sorted(ids), 2):
        unigram, bigram, score = similarity(terms[left], terms[right])
        scores[(left, right)] = scores[(right, left)] = score
        mutual = matrix[left][right] and matrix[right][left]
        both_disabled = {left, right} <= manual_only
        overlaps.append({"left": left, "right": right, "unigram_jaccard": unigram, "bigram_jaccard": bigram,
                         "score": score, "mutual_exclusion": mutual,
                         "both_model_invocation_disabled": both_disabled,
                         "unmitigated": score >= OVERLAP_THRESHOLD and not (mutual or both_disabled)})
    # Require explicit cross-exclusions only for confusable neighbors (lexical overlap >= threshold
    # or same hyphen-delimited family prefix) to avoid O(N^2) frontmatter prompt bloat.
    for skill in skills:
        label = skill["id"]
        row = matrix[label]
        missing = [
            sib_id for sib_id, excluded in row.items()
            if not excluded
            and not ({label, sib_id} <= manual_only)
            and (scores.get((label, sib_id), 0.0) >= OVERLAP_THRESHOLD or _same_family(label, sib_id))
        ]
        if missing:
            skill["issues"].append({"severity": "warning", "code": "missing_cross_exclusion",
                                    "detail": ", ".join(missing)})
    unmitigated = sum(row["unmitigated"] for row in overlaps)
    issues = [item["severity"] for skill in skills for item in skill["issues"]]
    errors, warnings = issues.count("error"), issues.count("warning") + unmitigated
    links = [link for skill in skills for link in skill["links"]]
    return seal(SCHEMAS[0], {"exit_code": 2 if errors else 1 if warnings else 0,
                           "settings": {"max_tokens": max_tokens, "require_authority_guard": require_guard,
                                        "overlap_threshold": OVERLAP_THRESHOLD},
                           "inputs": [sources[label] for label in sorted(ids)], "skills": skills,
                           "anti_triggers": matrix, "routing_overlap": overlaps,
                           "summary": {"skill_count": len(skills), "errors": errors, "warnings": warnings,
                                       "local_links": len(links), "broken_links": sum(not x["exists"] for x in links),
                                       "declared_exclusions": sum(sum(row.values()) for row in matrix.values()),
                                       "possible_exclusions": sum(map(len, matrix.values())),
                                       "unmitigated_overlaps": unmitigated}})
