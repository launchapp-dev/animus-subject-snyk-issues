# animus-subject-snyk-issues

Snyk issues subject backend for Animus.

## Install

```bash
animus plugin install launchapp-dev/animus-subject-snyk-issues --signature-policy strict
```

## Configuration

Required environment:

- `SNYK_TOKEN`
- `SNYK_ORG_ID`

Optional environment:

- `SNYK_API_URL` defaults to `https://api.snyk.io`.
- `SNYK_API_VERSION` defaults to `2025-11-05`.
- `SNYK_SCAN_ITEM_ID` filters by scan item relationship.
- `SNYK_SCAN_ITEM_TYPE` filters by scan item type, for example `project` or `environment`.
- `SNYK_ISSUE_TYPE` filters by Snyk issue type.
- `SNYK_SEVERITY` filters by effective severity.
- `SNYK_STATUS` filters by Snyk issue status.
- `SNYK_IGNORED` filters ignored issues.
- `SNYK_QUERY` applies a local text query to list calls.

## Subject Kind

This plugin serves `snyk.issue` subjects. Subject ids are shaped as:

```text
snyk.issue:d8db944b-d25a-477d-9c26-a63befad8ada
```

The plugin lists and reads organization issues through Snyk's REST Issues API.
Issue attributes, classes, coordinates, problems, severities, risk, resolution,
relationships, and scan item identifiers are preserved in `custom`.
