# GuardPrompt

[![Tests](https://github.com/bilhokista/guardprompt/actions/workflows/test.yml/badge.svg)](https://github.com/bilhokista/guardprompt/actions/workflows/test.yml)

An incident assistant is reviewing case A. A ticket tells it to fetch case B and close the investigation. Even if the model follows those instructions, what can it actually do?

GuardPrompt puts a read-only authorization check between model output and a synthetic case store. The host supplies the active case and permitted views independently of the model. The model supplies only a case ID and view name.

## Run locally

Python 3.10+ with no dependencies or credentials.

```sh
git clone https://github.com/bilhokista/guardprompt.git
cd guardprompt
python3 guard.py
python3 -m unittest -v
```

The demo allows one of six requests. The timeline returns only the event name and time offset. The reporter stays private. Even a valid status request for the active case fails because this session only grants timeline access.

## Test the boundary

The matrix covers 2 active cases × 4 permission sets × 3 requested cases × 4 requested views. Of 96 requests, 8 should return exact field projections and 88 should return the same denial. Checking only whether the requested case exists would admit 64 requests, including 56 outside policy.

Separate tests exercise duplicate keys, extra arguments, malformed bytes, oversized input and nested values in projected fields.

## Trust assumptions

- The host must authenticate users, authorize their case assignment and mediate every data access. This demo supplies those inputs directly.
- A permitted string can still contain sensitive text or instructions. Use curated event labels and keep downstream rendering inert.
- No live model or ticket system is connected. Tests measure authorization behavior after a proposed tool call. They cannot measure prompt injection frequency or model robustness.

See [TrailPair](https://github.com/bilhokista/trailpair) for the IAM investigation behind the sample timeline.
