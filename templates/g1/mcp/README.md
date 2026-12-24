# Sources and MCP for AIP G1 personas

Status: candidate template, not an Accepted AIP contract.

Personas need company knowledge: engineering standards, work items, merge requests, pull requests. The G1 policy declares per persona which context sources it may use (`sources[]`). This guide shows how a company makes those sources reachable by its agents, through a Model Context Protocol (MCP) server where one exists, otherwise through another adapter or a manual export.

If a source cannot be reached yet, setting one up is the suggested next step: pick a server from the table below, configure it read-only, and record it in the policy as `transport: mcp` or `adapter`. Until then declare it `manual`.

## How it fits together

1. The policy lists each source: `id`, `system`, `transport` (`mcp`, `adapter` or `manual`), `access: read`, `authorityClass`, `mandatoryFor`. A persona may cite only the sources in its own `sources` list.
2. Each agent tool is configured with an MCP server for every system it needs. `mcp-servers.example.json` is a generic sketch (a top-level `mcpServers` object as commonly used by agent tools; the exact file name and location differ per tool).
3. When a persona produces its deliverable, the change record (`change.yaml`) cites what was read: `sourceId`, `version` and `sha256`. The gate checks that citation against the policy.

## Persona, source, server, citation

The source ids are those of the reference policy; the last three are commented examples in it. Rename to your own.

| Persona | Policy source (`sourceId`) | Suggested MCP server | Cite in `change.yaml` |
|---|---|---|---|
| tech-lead | `jira-work-items` | jira | `version`: work-item key and revision, for example `ITEM-123 rev 4`; `sha256` of the text read |
| architect | `confluence-engineering-standards`, `jira-work-items` | confluence, jira | `version`: page version number; `sha256` of the page content read |
| developer | `confluence-engineering-standards` | confluence | as above |
| reviewer | `confluence-engineering-standards` | confluence | as above |
| qa | `jira-work-items` | jira | work-item key and revision; `sha256` of the acceptance criteria read |
| security | `confluence-engineering-standards` | confluence | page version; `sha256` of the content read |
| any (optional) | `azure-devops-work-items` | azure-devops | work-item id and revision |
| any (optional) | `gitlab-merge-requests` | gitlab | merge request IID and head commit |
| any (optional) | `github-pull-requests` | github | pull request number and head commit SHA |

Compute `sha256` over the exact content the agent was given (the page body or work-item text as returned or exported), and note in the deliverable how it was normalized if you normalize it. The digest is not something the source system supplies and the gate never checks it against the system: it is the producer's own fingerprint of what it read. The simplest way is to save that content to a file outside the repository and let the command hash it: `aip change submit ... --source "jira-work-items@ITEM-123 rev 4@file:../aip-local/ITEM-123.txt"` (at most 8 MiB). Per source:

| Source | What to save |
|---|---|
| Jira (MCP or REST) | the issue fields the agent was given (summary, description, acceptance criteria) as returned, for example the MCP tool result text or `GET /rest/api/3/issue/<key>` |
| Confluence | the page body at the cited version (MCP tool result, or `GET /wiki/api/v2/pages/<id>?body-format=storage`) |
| Azure DevOps work item | the work item JSON at the cited revision (`GET _apis/wit/workitems/<id>?$expand=all`) |
| GitLab merge request / GitHub pull request | the diff or description at the cited head commit, as the tool returned it |
| manual export | the exported file itself |

## Setting up a server

- One server entry per system. Use a server your company has reviewed and approved.
- Credentials come from the company secret store and the user's own identity (for example OAuth on behalf of the user), never from a shared account stored in the repository.
- Least privilege: read-only scopes, limited to the spaces, projects and repositories the persona needs.
- Never commit tokens, endpoints that identify your company, or the real configuration file.
- Keep the declared access in the policy at `read`; it is the only value G1 accepts.

## When a source has no MCP server

Use `transport: adapter` (a script, search index or connector your company runs) or `transport: manual`. For `manual`, a human exports the document, then cites its `version` (page version, revision, export date or commit) and the `sha256` of the exported file. The change record looks the same either way; only the path to the content differs.

## Limits

- The gate verifies the declaration and the citation: the persona may use that source, mandatory sources are cited, and the citation is well formed. It makes no live MCP call.
- It does not verify that the agent really read the page, nor that the cited version or digest matches what the system holds.
- It does not enforce access control. That is the MCP server's and the identity provider's job.
- A cited digest is evidence for reviewers and approvers, who remain responsible for judging the content.
