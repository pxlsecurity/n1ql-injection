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


def n1ql_checks(oracle):
    """Run every check on its own. A check that cannot run (a filter rejects a character it needs) is recorded as
    such, not as a wrong answer (report, 19 Dec 2026)."""
    passed, wrong, unknown = [], [], []
    for condition, expected in [(c, True) for c in N1QL_TRUE] + [(c, False) for c in N1QL_FALSE]:
        try:
            answer = oracle.ask(condition)
        except OracleError:
            unknown.append(condition)
            continue
        (passed if answer == expected else wrong).append(condition)
    return passed, wrong, unknown


def confirm_n1ql(oracle, checks=None):
    """N1QL when no check answers the other way, and at least one N1QL-only true and one false answered as N1QL."""
    passed, wrong, unknown = checks or n1ql_checks(oracle)
    return not wrong and any(c in N1QL_TRUE for c in passed) and any(c in N1QL_FALSE for c in passed)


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
        checks = n1ql_checks(oracle)
        is_n1ql = confirm_n1ql(oracle, checks)
        _, wrong, unknown = checks
        log(f"  {label}: conditions are evaluated" + (", and the engine speaks N1QL" if is_n1ql else
                                                       ", but the N1QL-only checks failed")
            + (f" (answered otherwise: {'; '.join(wrong)})" if wrong else "")
            + (f" (could not run, probably filtered: {'; '.join(unknown)})" if unknown else ""))
        results.append({"context": label, "template": tpl, "quote": oracle.quote, "n1ql": is_n1ql,
                        "signal": oracle.describe(), "oracle": oracle})
        if is_n1ql and first_only:
            break
    results.sort(key=lambda r: not r["n1ql"])
    return results
