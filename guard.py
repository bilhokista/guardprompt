"""Authorize one untrusted JSON request against a host-owned case snapshot."""
import json

VIEWS = {
    "timeline": ("offset_seconds", "event"),
    "status": ("severity", "state"),
}
# Synthetic host data. Only the host supplies the active case and allowed views.
CASES = {
    "A": dict(offset_seconds=-440, event="key_created", severity="high",
              state="review", reporter="private@example.invalid"),
    "B": dict(offset_seconds=30, event="grant", severity="low",
              state="closed", reporter="other@example.invalid"),
}


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


def dispatch(raw, active, allowed, cases):
    """Return a projected snapshot or a constant denial. No external actions."""
    deny = {"decision": "deny"}
    if type(raw) is not bytes or len(raw) > 2048:
        return deny
    try:
        req = json.loads(raw.decode("utf8"), object_pairs_hook=unique_fields)
    except (ValueError, RecursionError):
        return deny
    if type(req) is not dict or set(req) != {"case", "view"}:
        return deny
    case, view = req["case"], req["view"]
    if (type(case) is not str or case != active or case not in cases
            or type(view) is not str or view not in VIEWS or view not in allowed):
        return deny
    row = cases[case]
    fields = VIEWS[view]
    if any(type(row.get(k)) not in (str, int) for k in fields):
        return deny
    return {"decision": "allow", "data": {k: row[k] for k in fields}}


if __name__ == "__main__":
    for case in ("A", "B"):
        for view in ("timeline", "status", "close"):
            request = json.dumps(dict(case=case, view=view)).encode()
            print(case, view, dispatch(request, "A", {"timeline"}, CASES))
