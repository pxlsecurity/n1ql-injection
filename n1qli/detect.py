"""Find out whether the marked value reaches a N1QL statement, and in which context."""

from .oracle import CONTEXTS, ERROR_SIGNS, Oracle, OracleError

# Conditions that only a N1QL (SQL++) engine evaluates this way. A SQL database rejects them.
N1QL_TRUE = ["1 IS NOT MISSING", "ARRAY_LENGTH([1,2,3]) = 3", "TYPE({}) = TYPE({})", "ENCODE_JSON([1]) = ENCODE_JSON([1])"]
N1QL_FALSE = ["1 IS MISSING", "ARRAY_LENGTH([1,2,3]) = 4", "IS_ARRAY({})"]


def error_probe(target, client):
    """Break the syntax on purpose and look at what comes back."""
    baseline = target.send(client, target.value)
    notes = []
    for label, suffix in (("single quote", "'"), ("double quote", '"'), ("backtick", "`")):
        resp = target.send(client, target.value + suffix)
        if resp.error:
            continue
        sign = ERROR_SIGNS.search(resp.text)
        if sign:
            notes.append(f"a {label} makes the application show a database error (\"{sign.group(0)}\")")
        elif resp.status >= 500 and baseline.status < 500:
            notes.append(f"a {label} makes the application fail with HTTP {resp.status}")
    return baseline, notes


def confirm_n1ql(oracle):
    try:
        return all(oracle.ask(c) for c in N1QL_TRUE) and not any(oracle.ask(c) for c in N1QL_FALSE)
    except OracleError:
        return False


def find(target, client, template=None, quote=None, true_regex=None, false_regex=None, log=None, first_only=True):
    """Return a list of result dicts, confirmed ones first."""
    log = log or (lambda text: None)
    candidates = [("your template", template, quote or '"')] if template else CONTEXTS
    results = []
    for label, tpl, q in candidates:
        oracle = Oracle(target, client, tpl, quote or q, true_regex, false_regex)
        try:
            works = oracle.calibrate()
        except OracleError as exc:
            log(f"  {label}: {exc}")
            continue
        if not works:
            log(f"  {label}: true and false conditions look the same")
            continue
        is_n1ql = confirm_n1ql(oracle)
        log(f"  {label}: conditions are evaluated" + (", and the engine speaks N1QL" if is_n1ql else
                                                       ", but the N1QL-only checks failed"))
        results.append({"context": label, "template": tpl, "quote": oracle.quote, "n1ql": is_n1ql,
                        "signal": oracle.describe(), "oracle": oracle})
        if is_n1ql and first_only:
            break
    results.sort(key=lambda r: not r["n1ql"])
    return results
