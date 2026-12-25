# Publishing to PyPI

Releases use PyPI Trusted Publishing: no API token is created or stored.

## One-time setup
1. On PyPI, open https://pypi.org/manage/account/publishing/ and add a pending publisher (GitHub):

| Field | Value |
|---|---|
| PyPI Project Name | `zendesk-token-check` |
| Owner | `structadev` |
| Repository name | `zendesk-token-check` |
| Workflow name | `publish.yml` |
| Environment name | `pypi` |

   For a rehearsal, do the same on https://test.pypi.org/manage/account/publishing/ with environment `testpypi`.
2. On GitHub, in this repository's Settings > Environments, create `pypi` (and `testpypi`). Adding a
   required reviewer to `pypi` gives one more confirmation before anything is uploaded.

## Release
Actions > "Publish to PyPI" > Run workflow, choose `pypi`, type `publish`.

A release cannot be replaced. To fix something, raise `version` in `pyproject.toml` and
`src/zendesk_token_check/__init__.py`, then publish again.
