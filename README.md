# Fortify SCA MCP

An [MCP](https://modelcontextprotocol.io) server that lets AI agents check open source
dependencies against your Fortify SCA (Debricked) policies, and list and fix the vulnerabilities
in your repository. Written in Go with the official
[MCP Go SDK](https://github.com/modelcontextprotocol/go-sdk).

## Tools

| Tool | What it does | Available |
|---|---|---|
| `check_dependency_policy_compliance` | Checks 1–5 versioned package URLs (PURLs) against your policies, so agents vet a dependency before adding or recommending it. | Always |
| `authenticate` | Signs in through the `debricked auth login` browser flow after `AUTHENTICATION_REQUIRED`, with the user's consent. | Host supplies login (`debricked mcp start`) |
| `list_vulnerabilities` | Lists vulnerabilities from the latest scan of a branch, with severity, fix information and whether the scan is stale. Read-only. | Host supplies it (`debricked mcp start`) |
| `fix_vulnerabilities` | Writes dependency fixes to the working tree, after the user confirms. Never commits. | Host supplies it (`debricked mcp start`) |

The standalone binary exposes only `check_dependency_policy_compliance`.

## Quick start

```bash
go build -o fortify-sca-mcp .
FORTIFY_SCA_ACCESS_TOKEN=<token> ./fortify-sca-mcp
```

The server speaks MCP over stdio. Register it in your MCP client, for example in VS Code
(`.vscode/mcp.json`):

```json
{
	"servers": {
		"fortify-sca": {
			"command": "/path/to/fortify-sca-mcp",
			"env": { "FORTIFY_SCA_ACCESS_TOKEN": "<token>" }
		}
	}
}
```

To get all four tools, use the Debricked CLI instead: `debricked mcp start`.

## Configuration

| Variable | Required | Default |
|---|---|---|
| `FORTIFY_SCA_ACCESS_TOKEN` | Yes | |
| `FORTIFY_SCA_BASE_URL` | No | `https://debricked.com` |
| `FORTIFY_SCA_API_VERSION` | No | `1.0` |
| `MCP_TRANSPORT` | No | `stdio` (the only supported value) |

**Authentication.** The access token is never sent to the API directly. The server exchanges it at
`POST {BASE_URL}/api/login_refresh` for a short-lived bearer token, caches it in memory and
refreshes it 60 seconds before it expires (50 minutes for opaque tokens), or once after a `401`.

## Tool reference

### `check_dependency_policy_compliance`

| Input | Description |
|---|---|
| `purls` | 1–5 distinct, versioned PURLs, e.g. `pkg:npm/react@19.1.8` |
| `repo_url` | Git remote URL (SSH or HTTPS) |
| `repo_name` | Repository with owner, e.g. `my-org/my-repo` |

Returns one result per PURL plus shared `blockingRules`. Resolve each result's `blockingRuleIds`
against `blockingRules` and use that rule's `matches` for the package's own evidence; never
attribute one package's evidence to another. Per-package results are authoritative; `summary` is
optional. Any failure (invalid input, authentication, plan, timeout) returns
`POLICY_CHECK_UNAVAILABLE` with a `reason`, which is never an approval.

### `authenticate`

Exposed only when the host supplies a login flow (`Options.Authenticate` and
`Options.TokenFetcher`), not with a plain access token. After `AUTHENTICATION_REQUIRED`, the agent
asks the user, calls it with `{"confirmed": true}`, waits up to five minutes for the browser login
and retries the original call once.

### `list_vulnerabilities`

| Input | Description |
|---|---|
| `branch` | Branch to read; defaults to the checked-out branch |
| `min_severity` | `low`, `medium`, `high` or `critical` |
| `cves` | Only these CVE IDs (at most 50) |
| `path` | Path inside the git repository; defaults to the working directory |
| `repository` | Only after the user picks one of the returned `repository_suggestions` |

All inputs are optional. Reads the latest completed scan; it does not scan. Returns at most 50
findings with `summary` counts, `truncated`, the scanned commit and `isStale` when that commit is
not local `HEAD`.

### `fix_vulnerabilities`

| Input | Description |
|---|---|
| `cves` | CVE IDs to fix (at most 50), **or** |
| `all` | `true` to fix every listed vulnerability, optionally limited by `min_severity` |
| `branch`, `path`, `repository` | As for `list_vulnerabilities` |
| `confirmed` | `true` only after the user approved the confirmation |

Requires a clean working tree. Before writing, it asks the user to confirm, showing the CVE count
and severities. It uses MCP elicitation when the client supports it; otherwise it returns
`status: "confirmation_required"` until it is called again with `confirmed: true`. It returns
`updatedFiles`, `notFixed`, `pullRequestId` and an `undoCommand`, never file contents. Only one fix
runs at a time.

### Vulnerability errors

Errors have the form `{status: "error", errorCode, reason, nextAction}`.

| `errorCode` | Meaning |
|---|---|
| `REPOSITORY_NOT_SCANNED`, `BRANCH_NOT_FOUND` | No completed scan; run `debricked scan` |
| `REPOSITORY_NOT_FOUND` | No accessible repository matches |
| `WORKING_TREE_DIRTY` | Commit or stash the listed files first |
| `AUTHENTICATION_REQUIRED`, `ACCESS_DENIED` | Sign in, or the user lacks access |
| `INVALID_REQUEST`, `NOT_A_GIT_REPOSITORY` | Fix the arguments or the path |
| `TOO_MANY_VULNERABILITIES` | Too many findings to fix at once; narrow the selection |
| `TIMEOUT` | Debricked did not answer in time |
| `VULNERABILITIES_UNAVAILABLE` | Debricked could not be reached or returned an unexpected response |
| `REMEDIATION_FAILED` | The fix failed; `retryAllowed` says whether a retry is safe |

## Make agents use the tools

The server sends MCP `instructions` on `initialize`, and the tool descriptions say when to call
each tool. Some hosts ignore server instructions, so also add a repository instruction file. For
GitHub Copilot, create `.github/copilot-instructions.md`:

```markdown
## Dependency policy (Fortify SCA / Debricked)

Before adding, installing, upgrading, importing or recommending a dependency, including pinned
transitive ones, call `check_dependency_policy_compliance` with 1–5 distinct, versioned PURLs.

- **Allowed:** Only when `recommendation` is `allowed` and `isPolicyCompliant` is `true`. Name the
  approved package and version and credit Fortify SCA (Debricked).
- **Blocked:** Do not add it. Report every rule's condition, the package's own trigger evidence and
  the configuration URL when present. If `blockingRulesTruncated`, say the list is incomplete.
  Never invent details or guess which OR branch matched.
- **Unavailable or item error:** Report the reason, never claim approval, and ask before going on.
- **Alternatives:** Inspect how the blocked package is used, then propose up to five exact,
  versioned PURLs as unchecked candidates. Check them in one call only after the user approves
  that exact list, and recommend only those that pass. Approval allows checking, not installing,
  and never overrides a block.
- **Sign-in:** On `AUTHENTICATION_REQUIRED`, ask the user, call `authenticate` with
  `confirmed: true` if available, and retry once. Never loop.

## Vulnerabilities

- When asked about vulnerabilities, CVEs or what can be fixed, call `list_vulnerabilities`. Report
  the summary counts, say how many are shown if `truncated`, and if `isStale` name the scanned
  commit and suggest `debricked scan`.
- On `REPOSITORY_NOT_SCANNED` or `BRANCH_NOT_FOUND`, suggest `debricked scan`; never report that
  there are no vulnerabilities. On `repository_suggestions`, ask the user to pick one.
- Call `fix_vulnerabilities` only when the user asks. Show the confirmation and wait for approval;
  never retry a fix automatically and never commit or push unless asked. Afterwards report
  `updatedFiles` and every `notFixed` reason, then suggest running tests and `debricked scan`.
```

Use the same text in `AGENTS.md`, `CLAUDE.md` or `.cursor/rules/` for other agents.

## Embed in a Go program

The public API is `github.com/debricked/fortify-sca-mcp/v26/pkg/server`; packages under
`internal/` cannot be imported.

```go
import (
	"os"

	"github.com/debricked/fortify-sca-mcp/v26/pkg/server"
)

err := server.Serve(ctx, server.Options{
	AccessToken: accessToken,
	BaseURL:     "https://debricked.com",
	APIVersion:  "1.0",
}, os.Stdin, os.Stdout)
```

The host owns authentication, cancellation and the streams; the package never reads the
environment or process stdio. Optional `Options`:

| Option | Enables |
|---|---|
| `TokenFetcher` | Bearer tokens from the host's own session, instead of `AccessToken` |
| `Authenticate` (with `TokenFetcher`) | The `authenticate` tool |
| `ListVulnerabilities` | The `list_vulnerabilities` tool; the host owns git and the Debricked API |
| `FixVulnerabilities` (with `ListVulnerabilities`) | The `fix_vulnerabilities` tool, called only after the user confirmed |

## Development

```bash
make build   # go build -o fortify-sca-mcp .
make test    # go test ./...
make run     # go run .
```

## Release

Releases are source-only Go module releases. Push a `v26.x.y` tag (the module path is `.../v26`)
to run the release workflow: it tests, builds and creates a GitHub Release with generated notes.

```bash
go get github.com/debricked/fortify-sca-mcp/v26@v26.4.0
```

The MCP server version and the Fortify SCA API version are independent of the module tag.
