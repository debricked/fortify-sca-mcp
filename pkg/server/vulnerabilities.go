package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Error codes the vulnerability callbacks report through VulnerabilityError.
const (
	ErrorCodeInvalidRequest       = "INVALID_REQUEST"
	ErrorCodeNotAGitRepository    = "NOT_A_GIT_REPOSITORY"
	ErrorCodeRepositoryNotFound   = "REPOSITORY_NOT_FOUND"
	ErrorCodeBranchNotFound       = "BRANCH_NOT_FOUND"
	ErrorCodeRepositoryNotScanned = "REPOSITORY_NOT_SCANNED"
	ErrorCodeWorkingTreeDirty     = "WORKING_TREE_DIRTY"
	ErrorCodeAccessDenied         = "ACCESS_DENIED"
	ErrorCodeTimeout              = "TIMEOUT"
	ErrorCodeRemediationFailed    = "REMEDIATION_FAILED"
	// ErrorCodeVulnerabilitiesUnavailable is any other failure to list vulnerabilities.
	ErrorCodeVulnerabilitiesUnavailable = "VULNERABILITIES_UNAVAILABLE"
)

const (
	errorCodeAuthenticationRequired = "AUTHENTICATION_REQUIRED"
	errorCodeTooManyVulnerabilities = "TOO_MANY_VULNERABILITIES"
)

const (
	statusVulnerabilitiesListed = "vulnerabilities_listed"
	statusRepositorySuggestions = "repository_suggestions"
)

// maxRequestedCVEs matches the backend's list cap, so a CVE filter can always be listed in full.
const maxRequestedCVEs = 50

var cvePattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,21}$`)

var severityOrder = []string{"critical", "high", "medium", "low"}

// ErrAuthenticationRequired is returned, possibly wrapped, by a vulnerability callback when
// Debricked rejected or could not obtain credentials.
var ErrAuthenticationRequired = errors.New("authentication required")

// VulnerabilityError is a failure a vulnerability callback reports with a code the agent can act
// on. Message is shown to the model, so it must not contain file contents, tokens or customer data.
type VulnerabilityError struct {
	Code    string
	Message string
	// Files lists paths relevant to the failure, such as uncommitted changes.
	Files []string
}

func (e *VulnerabilityError) Error() string {
	return e.Code + ": " + e.Message
}

// ListVulnerabilitiesRequest selects the scan results to list. Repository and branch default to
// the git repository at Path, or the working directory.
type ListVulnerabilitiesRequest struct {
	Path string
	// Repository is the Debricked repository name, overriding the name inferred from the git remote.
	Repository  string
	Branch      string
	MinSeverity string
	CVEs        []string
	// RequireCleanWorkingTree makes the callback fail with WORKING_TREE_DIRTY, before contacting
	// Debricked, when the working tree has uncommitted changes.
	RequireCleanWorkingTree bool
}

// VulnerabilityList is the latest scan's vulnerabilities, as the Debricked agent API returns them,
// plus whether the scanned commit differs from local HEAD.
type VulnerabilityList struct {
	// Status is "vulnerabilities_listed" or "repository_suggestions".
	Status          string                 `json:"status"`
	RepositoryID    int                    `json:"repositoryId,omitempty"`
	RepositoryName  string                 `json:"repositoryName,omitempty"`
	MatchedBy       string                 `json:"matchedBy,omitempty"`
	Branch          string                 `json:"branch,omitempty"`
	ScannedCommit   *ScannedCommit         `json:"scannedCommit,omitempty"`
	LocalCommit     string                 `json:"localCommit,omitempty"`
	IsStale         bool                   `json:"isStale"`
	Summary         VulnerabilitySummary   `json:"summary"`
	Vulnerabilities []Vulnerability        `json:"vulnerabilities"`
	Truncated       bool                   `json:"truncated"`
	Message         string                 `json:"message,omitempty"`
	Suggestions     []RepositorySuggestion `json:"suggestions,omitempty"`
}

type ScannedCommit struct {
	Hash      string `json:"hash"`
	ScannedAt string `json:"scannedAt"`
}

type VulnerabilitySummary struct {
	Total        int  `json:"total"`
	Critical     int  `json:"critical"`
	High         int  `json:"high"`
	Medium       int  `json:"medium"`
	Low          int  `json:"low"`
	FixAvailable int  `json:"fixAvailable"`
	FixInfoReady bool `json:"fixInfoReady"`
}

type Vulnerability struct {
	CVE       string            `json:"cve"`
	Severity  string            `json:"severity"`
	CVSS      *float64          `json:"cvss"`
	EPSS      *float64          `json:"epss"`
	Exploited bool              `json:"exploited"`
	Package   string            `json:"package"`
	Version   string            `json:"version"`
	Files     []string          `json:"files"`
	Fix       *VulnerabilityFix `json:"fix"`
	Link      string            `json:"link,omitempty"`
}

type VulnerabilityFix struct {
	RootDependency string  `json:"rootDependency"`
	FromVersion    string  `json:"fromVersion"`
	ToVersion      *string `json:"toVersion"`
	// Type is "upgrade", "reinstall" or "unknown".
	Type string `json:"type"`
}

type RepositorySuggestion struct {
	RepositoryID   int    `json:"repositoryId"`
	RepositoryName string `json:"repositoryName"`
}

// FixVulnerabilitiesRequest selects the fixes to write. Exactly one of CVEs and All is set.
// Repository and Branch are the ones Debricked listed, which the user confirmed.
type FixVulnerabilitiesRequest struct {
	Path       string
	Repository string
	Branch     string
	CVEs       []string
	// All fixes every vulnerability Debricked lists for the branch.
	All bool
}

type NotFixedVulnerability struct {
	CVE    string `json:"cve"`
	Reason string `json:"reason"`
}

// FixVulnerabilitiesResult reports what a fix wrote. It never carries file contents. On failure,
// it reports what was done before the failure.
type FixVulnerabilitiesResult struct {
	Repository    string
	Branch        string
	UpdatedFiles  []string
	NotFixed      []NotFixedVulnerability
	PullRequestID int
	CommitMessage string
	// UndoCommand discards the written files, e.g. "git checkout -- package-lock.json".
	UndoCommand string
}

const listVulnerabilitiesDescription = `List the vulnerabilities found by the latest completed Fortify SCA (Debricked) scan of this git repository's checked-out branch. Read-only; it does not scan.

Returns up to 50 findings, most severe first, each with cve, severity, cvss, epss, exploited, package,
version, files and fix (rootDependency fromVersion -> toVersion, or null when fix data is not ready).
summary counts every matching finding; when truncated is true, say "showing N of summary.total".
If isStale is true, tell the user which commit was scanned and suggest running debricked scan.
Repository and branch are inferred from git; pass repository only after the user picks one of
repository_suggestions.`

const fixVulnerabilitiesDescription = `Write Fortify SCA (Debricked) dependency fixes for selected CVEs, or all=true (optionally with min_severity), to the local files of this git repository. Only call this when the user asks to fix vulnerabilities.

The working tree must be clean. The user must confirm: the tool asks through the client when it can;
otherwise it returns status=confirmation_required with the CVE count and severity breakdown, which
you must show to the user, and you may call again with confirmed=true only after they approve.
Returns updatedFiles, notFixed with reasons, pullRequestId and undoCommand; never file contents.
Never retry automatically, and never commit or push unless the user asks.`

const vulnerabilityInstructions = `

Vulnerabilities in this repository (latest Fortify SCA (Debricked) scan):
- When the user asks about vulnerabilities, CVEs or what can be fixed, or after a policy block,
	offer list_vulnerabilities. It reads the latest scan of the checked-out branch and does not scan.
	Report summary counts; if truncated, say how many of summary.total are shown. If isStale, say
	which commit was scanned and suggest debricked scan.
- For REPOSITORY_NOT_SCANNED or BRANCH_NOT_FOUND, suggest debricked scan; never report that there
	are no vulnerabilities. For repository_suggestions, ask the user to pick one, then retry with it.
- Call fix_vulnerabilities only when the user asks to fix. Never fix without the user's
	confirmation, never retry a fix automatically, and never commit or push unless asked. Afterwards
	report updatedFiles and every notFixed reason, then suggest running tests and debricked scan.`

type ListVulnerabilitiesInput struct {
	MinSeverity string   `json:"min_severity,omitempty" jsonschema:"Only list findings at or above this severity: low, medium, high or critical"`
	CVEs        []string `json:"cves,omitempty" jsonschema:"Only list these CVE IDs, e.g. CVE-2021-23337 (at most 50)"`
	Path        string   `json:"path,omitempty" jsonschema:"Path inside the git repository. Defaults to the working directory"`
	Repository  string   `json:"repository,omitempty" jsonschema:"Debricked repository name exactly as listed in repository_suggestions, only after the user picked one"`
	Branch      string   `json:"branch,omitempty" jsonschema:"Branch to read the scan of. Defaults to the checked-out branch"`
}

type FixVulnerabilitiesInput struct {
	CVEs        []string `json:"cves,omitempty" jsonschema:"CVE IDs to fix (at most 50). Use either cves or all=true"`
	All         bool     `json:"all,omitempty" jsonschema:"Fix every listed vulnerability, optionally limited by min_severity"`
	MinSeverity string   `json:"min_severity,omitempty" jsonschema:"With all=true, only fix vulnerabilities at or above this severity: low, medium, high or critical"`
	Path        string   `json:"path,omitempty" jsonschema:"Path inside the git repository. Defaults to the working directory"`
	Repository  string   `json:"repository,omitempty" jsonschema:"Debricked repository name exactly as listed in repository_suggestions, only after the user picked one"`
	Branch      string   `json:"branch,omitempty" jsonschema:"Branch to compute fixes from. Defaults to the checked-out branch"`
	Confirmed   bool     `json:"confirmed,omitempty" jsonschema:"True only after the user approved the confirmation returned by status=confirmation_required"`
}

// confirmation is how fix_vulnerabilities can ask the user: through MCP elicitation when the client
// supports it, returned as an input request the SDK delivers, or else through the confirmed argument.
type confirmation struct {
	elicitationSupported bool
	// responses are the user's answers to earlier input requests of this call.
	responses mcp.InputResponseMap
}

func newConfirmation(req *mcp.CallToolRequest) confirmation {
	if req == nil || req.Session == nil || req.Params == nil {
		return confirmation{}
	}
	params := req.Session.InitializeParams()
	supported := params != nil && params.Capabilities != nil && params.Capabilities.Elicitation != nil
	return confirmation{elicitationSupported: supported, responses: req.Params.InputResponses}
}

// confirmationID binds an answer to the exact message, so that a plan that changed between rounds,
// e.g. after a new scan, is asked again.
func confirmationID(message string) string {
	sum := sha256.Sum256([]byte(message))
	return "confirm-fix-" + hex.EncodeToString(sum[:8])
}

// answer returns the user's answer to message, if they gave one.
func (c confirmation) answer(message string) (approved bool, answered bool) {
	result, ok := c.responses[confirmationID(message)].(*mcp.ElicitResult)
	if !ok {
		return false, false
	}
	confirmed, _ := result.Content["confirm"].(bool)
	return result.Action == "accept" && confirmed, true
}

func elicitationRequest(message string) *mcp.CallToolResult {
	return &mcp.CallToolResult{InputRequests: mcp.InputRequestMap{
		confirmationID(message): &mcp.ElicitParams{
			Mode:    "form",
			Message: message,
			RequestedSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"confirm": map[string]any{"type": "boolean", "title": "Apply these fixes to the local files", "default": false},
				},
				"required": []string{"confirm"},
			},
		},
	}}
}

type vulnerabilityTools struct {
	list          func(context.Context, ListVulnerabilitiesRequest) (*VulnerabilityList, error)
	fix           func(context.Context, FixVulnerabilitiesRequest) (*FixVulnerabilitiesResult, error)
	authAvailable bool
	fixMu         sync.Mutex
}

func registerVulnerabilityTools(server *mcp.Server, options Options) {
	if options.ListVulnerabilities == nil {
		return
	}
	tools := &vulnerabilityTools{
		list:          options.ListVulnerabilities,
		fix:           options.FixVulnerabilities,
		authAvailable: options.Authenticate != nil && options.TokenFetcher != nil,
	}
	mcp.AddTool(server, &mcp.Tool{
		Name:        "list_vulnerabilities",
		Title:       "List vulnerabilities",
		Description: listVulnerabilitiesDescription,
		Annotations: &mcp.ToolAnnotations{
			Title:           "List vulnerabilities",
			ReadOnlyHint:    true,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  true,
			OpenWorldHint:   boolPtr(true),
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, input ListVulnerabilitiesInput) (*mcp.CallToolResult, map[string]any, error) {
		return nil, tools.handleList(ctx, input), nil
	})
	if options.FixVulnerabilities == nil {
		return
	}
	mcp.AddTool(server, &mcp.Tool{
		Name:        "fix_vulnerabilities",
		Title:       "Fix vulnerabilities",
		Description: fixVulnerabilitiesDescription,
		Annotations: &mcp.ToolAnnotations{
			Title:           "Fix vulnerabilities",
			ReadOnlyHint:    false,
			DestructiveHint: boolPtr(true),
			IdempotentHint:  false,
			OpenWorldHint:   boolPtr(true),
		},
	}, func(ctx context.Context, req *mcp.CallToolRequest, input FixVulnerabilitiesInput) (*mcp.CallToolResult, map[string]any, error) {
		return tools.handleFix(ctx, newConfirmation(req), input)
	})
}

func (t *vulnerabilityTools) handleList(ctx context.Context, input ListVulnerabilitiesInput) map[string]any {
	minSeverity, err := normalizeSeverity(input.MinSeverity)
	if err != nil {
		return invalidRequest(err.Error())
	}
	cves, err := normalizeCVEs(input.CVEs)
	if err != nil {
		return invalidRequest(err.Error())
	}
	if err := validateTarget(input.Path, input.Repository, input.Branch); err != nil {
		return invalidRequest(err.Error())
	}

	list, err := t.list(ctx, ListVulnerabilitiesRequest{
		Path: input.Path, Repository: input.Repository, Branch: input.Branch, MinSeverity: minSeverity, CVEs: cves,
	})
	if err != nil {
		return t.errorOutput(err, ErrorCodeVulnerabilitiesUnavailable)
	}
	if list.Status == statusRepositorySuggestions {
		return suggestionsOutput(list)
	}

	list.Vulnerabilities = nonNil(list.Vulnerabilities)
	out := toMap(list)
	if list.IsStale && list.ScannedCommit != nil {
		out["staleWarning"] = fmt.Sprintf(
			"The latest scan is of commit %s (scanned %s), not local HEAD %s. Mention this; run debricked scan for current results.",
			list.ScannedCommit.Hash, list.ScannedCommit.ScannedAt, list.LocalCommit)
	}
	return out
}

// fixPlan is what fix_vulnerabilities asks the user to approve.
type fixPlan struct {
	list *VulnerabilityList
	// cves are the CVEs to fix; nil fixes all.
	cves []string
	// notInScan are requested CVEs the scan does not have.
	notInScan []string
	counts    map[string]int
	// unit is "CVE" when counts are per CVE, or "finding" when only the truncated summary is known.
	unit string
}

// handleFix returns either a result that asks the user to confirm through elicitation, or the
// tool output.
func (t *vulnerabilityTools) handleFix(ctx context.Context, confirm confirmation, input FixVulnerabilitiesInput) (*mcp.CallToolResult, map[string]any, error) {
	if !t.fixMu.TryLock() {
		return nil, map[string]any{"status": "remediation_in_progress", "message": "A fix is already running. Wait for it to finish; do not retry automatically."}, nil
	}
	defer t.fixMu.Unlock()

	plan, out := t.prepareFix(ctx, input)
	if out != nil {
		return nil, out, nil
	}
	message := plan.confirmationMessage()
	approved := input.Confirmed
	if confirm.elicitationSupported {
		// The user's answer replaces confirmed, which the model sets.
		var answered bool
		if approved, answered = confirm.answer(message); !answered {
			return elicitationRequest(message), nil, nil
		}
	} else if !approved {
		return nil, map[string]any{
			"status":          "confirmation_required",
			"message":         message,
			"cveCount":        plan.count(),
			"countUnit":       plan.unit,
			"severityCounts":  plan.counts,
			"cves":            plan.displayCVEs(),
			"withoutKnownFix": plan.withoutKnownFix(),
			"nextAction":      "Show this message to the user and ask for approval. Call fix_vulnerabilities again with the same arguments and confirmed=true only after they approve.",
		}, nil
	}
	if !approved {
		return nil, map[string]any{"status": "cancelled", "message": "The user did not approve the fix. No files were changed."}, nil
	}
	return nil, t.applyFix(ctx, input, plan), nil
}

// prepareFix validates the input and lists what would be fixed, or returns the output to stop with.
func (t *vulnerabilityTools) prepareFix(ctx context.Context, input FixVulnerabilitiesInput) (*fixPlan, map[string]any) {
	minSeverity, err := normalizeSeverity(input.MinSeverity)
	if err != nil {
		return nil, invalidRequest(err.Error())
	}
	cves, err := normalizeCVEs(input.CVEs)
	if err != nil {
		return nil, invalidRequest(err.Error())
	}
	switch {
	case input.All && len(cves) > 0:
		return nil, invalidRequest("Use either cves or all=true, not both.")
	case !input.All && len(cves) == 0:
		return nil, invalidRequest("Set cves, or all=true to fix every listed vulnerability.")
	case !input.All && minSeverity != "":
		return nil, invalidRequest("min_severity applies only with all=true.")
	}
	if err := validateTarget(input.Path, input.Repository, input.Branch); err != nil {
		return nil, invalidRequest(err.Error())
	}

	list, err := t.list(ctx, ListVulnerabilitiesRequest{
		Path: input.Path, Repository: input.Repository, Branch: input.Branch,
		MinSeverity: minSeverity, CVEs: cves, RequireCleanWorkingTree: true,
	})
	if err != nil {
		return nil, t.errorOutput(err, ErrorCodeVulnerabilitiesUnavailable)
	}
	if list.Status == statusRepositorySuggestions {
		return nil, suggestionsOutput(list)
	}
	return planFix(list, input.All, minSeverity, cves)
}

func (t *vulnerabilityTools) applyFix(ctx context.Context, input FixVulnerabilitiesInput, plan *fixPlan) map[string]any {
	result, err := t.fix(ctx, FixVulnerabilitiesRequest{
		Path: input.Path, Repository: plan.list.RepositoryName, Branch: plan.list.Branch, CVEs: plan.cves, All: plan.cves == nil,
	})
	if result == nil {
		result = &FixVulnerabilitiesResult{}
	}
	if err == nil {
		return fixOutput(plan, result)
	}
	out := t.errorOutput(err, ErrorCodeRemediationFailed)
	out["retryAllowed"] = result.PullRequestID == 0 && len(result.UpdatedFiles) == 0
	if out["retryAllowed"] == false {
		out["updatedFiles"] = nonNil(result.UpdatedFiles)
		out["pullRequestId"] = result.PullRequestID
		if result.UndoCommand != "" {
			out["undoCommand"] = result.UndoCommand
		}
		out["nextAction"] = "Debricked already recorded this fix. Do not retry. Tell the user which files were written and how to discard them."
	}
	return out
}

func planFix(list *VulnerabilityList, all bool, minSeverity string, requested []string) (*fixPlan, map[string]any) {
	plan := &fixPlan{list: list, counts: map[string]int{}, unit: "CVE"}
	listed := distinctCVEs(list.Vulnerabilities)
	nothingToFix := map[string]any{
		"status":     "nothing_to_fix",
		"message":    "The latest scan has no matching vulnerabilities. No files were changed.",
		"nextAction": "If the scan is outdated, suggest running debricked scan.",
	}

	switch {
	case !all:
		if list.Truncated {
			plan.cves = requested
			plan.summaryCounts()
			break
		}
		for _, cve := range requested {
			if _, ok := listed[cve]; ok {
				plan.cves = append(plan.cves, cve)
				plan.counts[listed[cve]]++
			} else {
				plan.notInScan = append(plan.notInScan, cve)
			}
		}
		if len(plan.cves) == 0 {
			nothingToFix["notFixed"] = notInScanEntries(plan.notInScan)
			nothingToFix["message"] = "None of the requested CVEs are in the latest scan of this branch. No files were changed."
			return nil, nothingToFix
		}
	case list.Summary.Total == 0:
		return nil, nothingToFix
	case minSeverity != "":
		if list.Truncated {
			return nil, map[string]any{
				"status":    "error",
				"errorCode": errorCodeTooManyVulnerabilities,
				"reason": fmt.Sprintf("%d findings match min_severity=%s, more than can be listed at once, so the full set to fix is unknown.",
					list.Summary.Total, minSeverity),
				"nextAction": "Ask the user to fix a higher severity first or pick CVEs from list_vulnerabilities, or use all=true without min_severity.",
			}
		}
		for cve, severity := range listed {
			plan.cves = append(plan.cves, cve)
			plan.counts[severity]++
		}
		sort.Strings(plan.cves)
	case list.Truncated:
		plan.summaryCounts()
	default:
		for _, severity := range listed {
			plan.counts[severity]++
		}
	}
	return plan, nil
}

func (p *fixPlan) summaryCounts() {
	p.unit = "finding"
	s := p.list.Summary
	p.counts = map[string]int{"critical": s.Critical, "high": s.High, "medium": s.Medium, "low": s.Low}
	if other := s.Total - s.Critical - s.High - s.Medium - s.Low; other > 0 {
		p.counts["none"] = other
	}
}

func (p *fixPlan) count() int {
	total := 0
	for _, n := range p.counts {
		total += n
	}
	return total
}

func (p *fixPlan) displayCVEs() []string {
	if p.cves != nil {
		return p.cves
	}
	return sortedKeys(distinctCVEs(p.list.Vulnerabilities))
}

// withoutKnownFix returns the CVEs to fix whose listed findings all lack a known fix. It is empty
// when the list is truncated, since unlisted findings might have one.
func (p *fixPlan) withoutKnownFix() []string {
	unfixable := []string{}
	if p.list.Truncated {
		return unfixable
	}
	fixable := map[string]bool{}
	for _, v := range p.list.Vulnerabilities {
		if !fixable[v.CVE] {
			fixable[v.CVE] = v.Fix != nil && v.Fix.Type != "" && v.Fix.Type != "unknown"
		}
	}
	for _, cve := range p.displayCVEs() {
		if known, listed := fixable[cve]; listed && !known {
			unfixable = append(unfixable, cve)
		}
	}
	return unfixable
}

func (p *fixPlan) confirmationMessage() string {
	var parts []string
	for _, severity := range severityOrder {
		if n := p.counts[severity]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, severity))
		}
	}
	if n := p.counts["none"]; n > 0 {
		parts = append(parts, fmt.Sprintf("%d without a severity", n))
	}
	scope := ""
	if p.cves == nil {
		scope = "all vulnerabilities, "
	}
	n := p.count()
	unit := p.unit
	if n != 1 {
		unit += "s"
	}
	message := fmt.Sprintf("Fix %s%d %s (%s) in %s on branch %s?", scope, n, unit, strings.Join(parts, ", "), p.list.RepositoryName, p.list.Branch)
	if len(p.notInScan) > 0 {
		message += fmt.Sprintf(" Not in the latest scan, so skipped: %s.", strings.Join(p.notInScan, ", "))
	}
	if unfixable := p.withoutKnownFix(); len(unfixable) > 0 {
		message += fmt.Sprintf(" Debricked has no known fix for %s, so they will probably stay vulnerable.", strings.Join(unfixable, ", "))
	}
	if p.list.IsStale && p.list.ScannedCommit != nil {
		message += fmt.Sprintf(" The fixes are based on the scan of commit %s, not local HEAD.", p.list.ScannedCommit.Hash)
	}
	return message + " Debricked records a pull request and writes the updated dependency files to the working tree; nothing is committed."
}

func fixOutput(plan *fixPlan, result *FixVulnerabilitiesResult) map[string]any {
	notFixed := nonNil(result.NotFixed)
	reported := map[string]bool{}
	for _, entry := range notFixed {
		reported[entry.CVE] = true
	}
	for _, entry := range notInScanEntries(plan.notInScan) {
		if !reported[entry.CVE] {
			notFixed = append(notFixed, entry)
		}
	}

	out := map[string]any{
		"status":        "files_updated",
		"repository":    result.Repository,
		"branch":        result.Branch,
		"updatedFiles":  nonNil(result.UpdatedFiles),
		"notFixed":      notFixed,
		"pullRequestId": result.PullRequestID,
		"nextAction":    "Show the changed files and every notFixed reason. Suggest running the project's tests, then debricked scan to confirm the fixes. Do not commit or push unless the user asks.",
	}
	if result.UndoCommand != "" {
		out["undoCommand"] = result.UndoCommand
	}
	if result.CommitMessage != "" {
		out["suggestedCommitMessage"] = result.CommitMessage
	}
	if len(result.UpdatedFiles) == 0 {
		out["status"] = "no_files_updated"
		out["nextAction"] = "Tell the user no files changed and report every notFixed reason. Do not retry automatically."
	}
	return out
}

func (t *vulnerabilityTools) errorOutput(err error, fallbackCode string) map[string]any {
	var vulnErr *VulnerabilityError
	switch {
	case errors.Is(err, ErrAuthenticationRequired):
		slog.Warn("vulnerability request needs authentication")
		next := "Ask the user to sign in with debricked auth login, or configure an access token, then retry once."
		if t.authAvailable {
			next = "Ask the user for permission, call authenticate with confirmed=true, then retry the original request once."
		}
		return errorOutput(errorCodeAuthenticationRequired, "Debricked rejected or could not obtain credentials.", next, nil)
	case errors.As(err, &vulnErr):
		slog.Warn("vulnerability request failed", "errorCode", vulnErr.Code)
		return errorOutput(vulnErr.Code, vulnErr.Message, nextActionFor(vulnErr.Code), vulnErr.Files)
	default:
		slog.Warn("vulnerability request failed unexpectedly", "errorCode", fallbackCode)
		return errorOutput(fallbackCode, "The request to Fortify SCA (Debricked) failed.", "Report the failure to the user. Do not retry automatically.", nil)
	}
}

func nextActionFor(code string) string {
	switch code {
	case ErrorCodeRepositoryNotScanned, ErrorCodeBranchNotFound:
		return "Debricked has no scan of this branch. Suggest running debricked scan in the repository, then list again once it finishes."
	case ErrorCodeRepositoryNotFound:
		return "Check that the repository was scanned by Debricked and that the user can view it; suggest running debricked scan, or pass repository as the Debricked repository name."
	case ErrorCodeWorkingTreeDirty:
		return "Ask the user to commit or stash the listed changes, then try again."
	case ErrorCodeNotAGitRepository:
		return "Pass path to a directory inside a git repository."
	case ErrorCodeInvalidRequest:
		return "Fix the arguments and try again."
	case ErrorCodeAccessDenied:
		return "Tell the user their Debricked account lacks access to this repository."
	default:
		return "Report the failure to the user. Do not retry automatically."
	}
}

func errorOutput(code, reason, nextAction string, files []string) map[string]any {
	out := map[string]any{"status": "error", "errorCode": code, "reason": reason, "nextAction": nextAction}
	if len(files) > 0 {
		out["files"] = files
	}
	return out
}

func invalidRequest(reason string) map[string]any {
	return errorOutput(ErrorCodeInvalidRequest, reason, nextActionFor(ErrorCodeInvalidRequest), nil)
}

func suggestionsOutput(list *VulnerabilityList) map[string]any {
	return map[string]any{
		"status":      statusRepositorySuggestions,
		"message":     list.Message,
		"matchedBy":   list.MatchedBy,
		"suggestions": nonNil(list.Suggestions),
		"nextAction":  "Ask the user which repository this is, then retry with repository set to its repositoryName.",
	}
}

func normalizeSeverity(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return "", nil
	}
	for _, severity := range severityOrder {
		if value == severity {
			return value, nil
		}
	}
	return "", errors.New("min_severity must be low, medium, high or critical")
}

func normalizeCVEs(values []string) ([]string, error) {
	seen := map[string]bool{}
	var cves []string
	for _, value := range values {
		cve := strings.ToUpper(strings.TrimSpace(value))
		if !cvePattern.MatchString(cve) {
			return nil, fmt.Errorf("%q is not a CVE ID such as CVE-2021-23337", truncateRunes(value, 40))
		}
		if !seen[cve] {
			seen[cve] = true
			cves = append(cves, cve)
		}
	}
	if len(cves) > maxRequestedCVEs {
		return nil, fmt.Errorf("at most %d CVEs can be requested at once", maxRequestedCVEs)
	}
	return cves, nil
}

func validateTarget(path, repository, branch string) error {
	for name, value := range map[string]string{"path": path, "repository": repository, "branch": branch} {
		if strings.ContainsFunc(value, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return fmt.Errorf("%s must not contain control characters", name)
		}
	}
	return nil
}

// distinctCVEs maps each listed CVE to its severity.
func distinctCVEs(vulnerabilities []Vulnerability) map[string]string {
	cves := map[string]string{}
	for _, v := range vulnerabilities {
		cves[v.CVE] = v.Severity
	}
	return cves
}

func notInScanEntries(cves []string) []NotFixedVulnerability {
	entries := []NotFixedVulnerability{}
	for _, cve := range cves {
		entries = append(entries, NotFixedVulnerability{CVE: cve, Reason: "not_in_scanned_commit"})
	}
	return entries
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func nonNil[T any](values []T) []T {
	if values == nil {
		return []T{}
	}
	return values
}

func toMap(value any) map[string]any {
	encoded, err := json.Marshal(value)
	if err != nil {
		return map[string]any{}
	}
	out := map[string]any{}
	_ = json.Unmarshal(encoded, &out)
	return out
}

func truncateRunes(value string, n int) string {
	runes := []rune(value)
	if len(runes) <= n {
		return value
	}
	return string(runes[:n]) + "…"
}
