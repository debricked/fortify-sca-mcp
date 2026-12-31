package server

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type fakeVulnerabilities struct {
	list     *VulnerabilityList
	listErr  error
	fixRes   *FixVulnerabilitiesResult
	fixErr   error
	listReqs []ListVulnerabilitiesRequest
	fixReqs  []FixVulnerabilitiesRequest
}

func (f *fakeVulnerabilities) List(_ context.Context, req ListVulnerabilitiesRequest) (*VulnerabilityList, error) {
	f.listReqs = append(f.listReqs, req)
	return f.list, f.listErr
}

func (f *fakeVulnerabilities) Fix(_ context.Context, req FixVulnerabilitiesRequest) (*FixVulnerabilitiesResult, error) {
	f.fixReqs = append(f.fixReqs, req)
	return f.fixRes, f.fixErr
}

func (f *fakeVulnerabilities) options() Options {
	return Options{AccessToken: "test-token", ListVulnerabilities: f.List, FixVulnerabilities: f.Fix}
}

func scanList(truncated bool, vulnerabilities ...Vulnerability) *VulnerabilityList {
	list := &VulnerabilityList{
		Status: statusVulnerabilitiesListed, RepositoryName: "acme/repo", Branch: "main",
		ScannedCommit:   &ScannedCommit{Hash: "abc123", ScannedAt: "2026-12-20T10:00:00Z"},
		Vulnerabilities: vulnerabilities, Truncated: truncated,
	}
	for _, v := range vulnerabilities {
		list.Summary.Total++
		switch v.Severity {
		case "critical":
			list.Summary.Critical++
		case "high":
			list.Summary.High++
		}
	}
	return list
}

func finding(cve, severity string) Vulnerability {
	return Vulnerability{CVE: cve, Severity: severity, Package: "lodash", Version: "4.17.15", Files: []string{"package-lock.json"}}
}

func connect(t *testing.T, options Options, clientOptions *mcp.ClientOptions) *mcp.ClientSession {
	t.Helper()
	server, err := newServer(options)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	serverSession, err := server.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = serverSession.Close() })
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, clientOptions).Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func call(t *testing.T, session *mcp.ClientSession, name string, args map[string]any) map[string]any {
	t.Helper()
	result, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("%s failed: %#v", name, result.Content)
	}
	return result.StructuredContent.(map[string]any)
}

func TestVulnerabilityToolsAreListedOnlyWithCallbacks(t *testing.T) {
	fake := &fakeVulnerabilities{}
	for _, test := range []struct {
		name    string
		options Options
		want    []string
	}{
		{name: "standalone", options: Options{AccessToken: "test-token"}},
		{name: "list only", options: Options{AccessToken: "test-token", ListVulnerabilities: fake.List}, want: []string{"list_vulnerabilities"}},
		{name: "fix only", options: Options{AccessToken: "test-token", FixVulnerabilities: fake.Fix}},
		{name: "CLI", options: fake.options(), want: []string{"fix_vulnerabilities", "list_vulnerabilities"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			tools, err := connect(t, test.options, nil).ListTools(context.Background(), nil)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, tool := range tools.Tools {
				switch tool.Name {
				case "list_vulnerabilities":
					if !tool.Annotations.ReadOnlyHint || !tool.Annotations.IdempotentHint || *tool.Annotations.DestructiveHint {
						t.Errorf("list must be read-only and idempotent: %#v", tool.Annotations)
					}
				case "fix_vulnerabilities":
					if tool.Annotations.ReadOnlyHint || tool.Annotations.IdempotentHint || !*tool.Annotations.DestructiveHint {
						t.Errorf("fix must be destructive and not idempotent: %#v", tool.Annotations)
					}
				default:
					continue
				}
				got = append(got, tool.Name)
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("vulnerability tools = %v, want %v", got, test.want)
			}
		})
	}
}

func TestListVulnerabilitiesPassesFiltersAndWarnsWhenStale(t *testing.T) {
	list := scanList(true, finding("CVE-2021-23337", "high"))
	list.Summary.Total = 120
	list.IsStale, list.LocalCommit = true, "def456"
	fake := &fakeVulnerabilities{list: list}
	out := call(t, connect(t, fake.options(), nil), "list_vulnerabilities", map[string]any{
		"min_severity": " HIGH ", "cves": []string{"cve-2021-23337", "CVE-2021-23337"}, "branch": "main",
		"repository": "fortify-sca-mcp",
	})

	want := ListVulnerabilitiesRequest{Repository: "fortify-sca-mcp", Branch: "main", MinSeverity: "high", CVEs: []string{"CVE-2021-23337"}}
	if len(fake.listReqs) != 1 || !reflect.DeepEqual(fake.listReqs[0], want) {
		t.Fatalf("list request = %#v, want %#v", fake.listReqs, want)
	}
	if out["truncated"] != true || out["summary"].(map[string]any)["total"] != float64(120) || out["isStale"] != true {
		t.Fatalf("expected truncated, total and staleness passthrough: %#v", out)
	}
	if warning, _ := out["staleWarning"].(string); !strings.Contains(warning, "abc123") || !strings.Contains(warning, "debricked scan") {
		t.Fatalf("expected stale warning naming the scanned commit: %#v", out)
	}
}

func TestListVulnerabilitiesMapsOutcomes(t *testing.T) {
	for _, test := range []struct {
		name      string
		fake      fakeVulnerabilities
		args      map[string]any
		code      string
		status    string
		nextHas   string
		listCalls int
	}{
		{name: "not scanned", fake: fakeVulnerabilities{listErr: &VulnerabilityError{Code: ErrorCodeRepositoryNotScanned, Message: "No completed scan."}},
			code: ErrorCodeRepositoryNotScanned, nextHas: "debricked scan", listCalls: 1},
		{name: "unknown branch", fake: fakeVulnerabilities{listErr: fmt.Errorf("wrapped: %w", &VulnerabilityError{Code: ErrorCodeBranchNotFound, Message: "x"})},
			code: ErrorCodeBranchNotFound, nextHas: "debricked scan", listCalls: 1},
		{name: "auth", fake: fakeVulnerabilities{listErr: fmt.Errorf("401: %w", ErrAuthenticationRequired)},
			code: errorCodeAuthenticationRequired, nextHas: "retry", listCalls: 1},
		{name: "unexpected error is not leaked", fake: fakeVulnerabilities{listErr: errors.New("secret-token-value")},
			code: ErrorCodeVulnerabilitiesUnavailable, listCalls: 1},
		{name: "suggestions", fake: fakeVulnerabilities{list: &VulnerabilityList{Status: statusRepositorySuggestions,
			Suggestions: []RepositorySuggestion{{RepositoryID: 1, RepositoryName: "acme/repo"}}}},
			status: statusRepositorySuggestions, nextHas: "repository", listCalls: 1},
		{name: "invalid severity", args: map[string]any{"min_severity": "severe"}, code: ErrorCodeInvalidRequest},
		{name: "invalid CVE", args: map[string]any{"cves": []string{"GHSA-1234"}}, code: ErrorCodeInvalidRequest},
		{name: "invalid repository", args: map[string]any{"repository": "acme/repo\n"}, code: ErrorCodeInvalidRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			out := call(t, connect(t, test.fake.options(), nil), "list_vulnerabilities", test.args)
			if test.code != "" && out["errorCode"] != test.code {
				t.Fatalf("errorCode = %v, want %s: %#v", out["errorCode"], test.code, out)
			}
			if test.status != "" && out["status"] != test.status {
				t.Fatalf("status = %v, want %s: %#v", out["status"], test.status, out)
			}
			if next, _ := out["nextAction"].(string); !strings.Contains(next, test.nextHas) {
				t.Fatalf("nextAction %q does not mention %q", next, test.nextHas)
			}
			if strings.Contains(fmt.Sprint(out), "secret-token-value") {
				t.Fatalf("callback error leaked: %#v", out)
			}
			if len(test.fake.listReqs) != test.listCalls {
				t.Fatalf("list calls = %d, want %d", len(test.fake.listReqs), test.listCalls)
			}
		})
	}
}

func TestFixVulnerabilitiesRequiresConfirmationWithoutElicitation(t *testing.T) {
	fake := &fakeVulnerabilities{
		list:   scanList(false, finding("CVE-2021-1111", "critical"), finding("CVE-2021-2222", "high")),
		fixRes: &FixVulnerabilitiesResult{Repository: "acme/repo", Branch: "main", UpdatedFiles: []string{"package-lock.json"}, PullRequestID: 7, UndoCommand: "git checkout -- package-lock.json"},
	}
	session := connect(t, fake.options(), nil)
	args := map[string]any{"cves": []string{"CVE-2021-1111", "CVE-2021-2222", "CVE-2021-3333"}}

	out := call(t, session, "fix_vulnerabilities", args)
	if out["status"] != "confirmation_required" || len(fake.fixReqs) != 0 {
		t.Fatalf("expected confirmation before fixing: %#v, fix calls %d", out, len(fake.fixReqs))
	}
	if message := out["message"].(string); !strings.Contains(message, "Fix 2 CVEs (1 critical, 1 high)") || !strings.Contains(message, "CVE-2021-3333") {
		t.Fatalf("confirmation must show the count, severities and skipped CVEs: %q", message)
	}
	if !fake.listReqs[0].RequireCleanWorkingTree {
		t.Fatal("the working tree must be checked before contacting Debricked")
	}

	args["confirmed"] = true
	out = call(t, session, "fix_vulnerabilities", args)
	want := FixVulnerabilitiesRequest{Repository: "acme/repo", Branch: "main", CVEs: []string{"CVE-2021-1111", "CVE-2021-2222"}}
	if len(fake.fixReqs) != 1 || !reflect.DeepEqual(fake.fixReqs[0], want) {
		t.Fatalf("fix request = %#v, want %#v", fake.fixReqs, want)
	}
	if out["status"] != "files_updated" || out["pullRequestId"] != float64(7) || out["undoCommand"] != "git checkout -- package-lock.json" {
		t.Fatalf("unexpected fix output: %#v", out)
	}
	notFixed := out["notFixed"].([]any)
	if len(notFixed) != 1 || notFixed[0].(map[string]any)["cve"] != "CVE-2021-3333" {
		t.Fatalf("expected the CVE missing from the scan in notFixed: %#v", notFixed)
	}
}

func TestFixConfirmationWarnsAboutCVEsWithoutAKnownFix(t *testing.T) {
	toVersion := "4.17.11"
	upgradable := finding("CVE-2018-16487", "none")
	upgradable.Fix = &VulnerabilityFix{RootDependency: "lodash", FromVersion: "3.10.1", ToVersion: &toVersion, Type: "upgrade"}
	unknownInManifest := finding("CVE-2018-16487", "none")
	unknownInManifest.Fix = &VulnerabilityFix{RootDependency: "lodash", FromVersion: "3.10.1", Type: "unknown"}
	unknown := finding("CVE-2021-1111", "none")
	unknown.Fix = &VulnerabilityFix{RootDependency: "core", FromVersion: "3.3", Type: "unknown"}
	fake := &fakeVulnerabilities{list: scanList(false, unknownInManifest, upgradable, unknown, finding("CVE-2021-2222", "medium"))}
	session := connect(t, fake.options(), nil)

	out := call(t, session, "fix_vulnerabilities", map[string]any{"all": true})
	message := out["message"].(string)
	if !strings.Contains(message, "Fix all vulnerabilities, 3 CVEs (1 medium, 2 without a severity)") {
		t.Fatalf("severity none must be described in words: %q", message)
	}
	if !strings.Contains(message, "no known fix for CVE-2021-1111, CVE-2021-2222,") {
		t.Fatalf("confirmation must name the CVEs without a known fix: %q", message)
	}
	if got := out["withoutKnownFix"]; !reflect.DeepEqual(got, []any{"CVE-2021-1111", "CVE-2021-2222"}) {
		t.Fatalf("withoutKnownFix = %#v", got)
	}
}

func TestFixVulnerabilitiesAsksThroughElicitation(t *testing.T) {
	for _, test := range []struct {
		name      string
		action    string
		confirm   bool
		confirmed bool
		status    string
	}{
		{name: "accepted", action: "accept", confirm: true, status: "files_updated"},
		{name: "declined", action: "decline", confirmed: true, status: "cancelled"},
		{name: "accepted unchecked", action: "accept", confirm: false, status: "cancelled"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fake := &fakeVulnerabilities{list: scanList(false, finding("CVE-2021-1111", "critical")), fixRes: &FixVulnerabilitiesResult{UpdatedFiles: []string{"go.sum"}}}
			var asked string
			session := connect(t, fake.options(), &mcp.ClientOptions{
				ElicitationHandler: func(_ context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
					asked = req.Params.Message
					return &mcp.ElicitResult{Action: test.action, Content: map[string]any{"confirm": test.confirm}}, nil
				},
			})
			out := call(t, session, "fix_vulnerabilities", map[string]any{"all": true, "confirmed": test.confirmed})
			if !strings.Contains(asked, "Fix all vulnerabilities, 1 CVE (1 critical)") {
				t.Fatalf("unexpected confirmation %q", asked)
			}
			if out["status"] != test.status {
				t.Fatalf("status = %v, want %s", out["status"], test.status)
			}
			if fixed := len(fake.fixReqs) == 1; fixed != (test.status == "files_updated") {
				t.Fatalf("fix calls = %d for status %s", len(fake.fixReqs), test.status)
			}
		})
	}
}

func TestConfirmationAnswerAppliesOnlyToTheAskedPlan(t *testing.T) {
	asked := "Fix 1 CVE (1 critical) in acme/repo on branch main?"
	confirm := confirmation{elicitationSupported: true, responses: mcp.InputResponseMap{
		confirmationID(asked): &mcp.ElicitResult{Action: "accept", Content: map[string]any{"confirm": true}},
	}}
	if approved, answered := confirm.answer(asked); !approved || !answered {
		t.Fatal("expected the answer to the asked plan")
	}
	if _, answered := confirm.answer("Fix 2 CVEs (2 critical) in acme/repo on branch main?"); answered {
		t.Fatal("a changed plan must be asked again")
	}
}

func TestFixAllVulnerabilitiesResolvesTargets(t *testing.T) {
	two := scanList(false, finding("CVE-2021-2222", "high"), finding("CVE-2021-1111", "critical"), finding("CVE-2021-1111", "critical"))
	for _, test := range []struct {
		name string
		list *VulnerabilityList
		args map[string]any
		want *FixVulnerabilitiesRequest
		code string
		stat string
	}{
		{name: "all uses resolveAll", list: two, args: map[string]any{"all": true}, want: &FixVulnerabilitiesRequest{Repository: "acme/repo", Branch: "main", All: true}},
		{name: "min severity fixes the listed CVEs", list: two, args: map[string]any{"all": true, "min_severity": "high"},
			want: &FixVulnerabilitiesRequest{Repository: "acme/repo", Branch: "main", CVEs: []string{"CVE-2021-1111", "CVE-2021-2222"}}},
		{name: "truncated min severity is refused", list: scanList(true, finding("CVE-2021-2222", "high")),
			args: map[string]any{"all": true, "min_severity": "high"}, code: errorCodeTooManyVulnerabilities},
		{name: "nothing to fix", list: scanList(false), args: map[string]any{"all": true}, stat: "nothing_to_fix"},
		{name: "cves and all", list: two, args: map[string]any{"all": true, "cves": []string{"CVE-2021-1111"}}, code: ErrorCodeInvalidRequest},
		{name: "no target", list: two, args: map[string]any{}, code: ErrorCodeInvalidRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			fake := &fakeVulnerabilities{list: test.list, fixRes: &FixVulnerabilitiesResult{UpdatedFiles: []string{"go.sum"}}}
			test.args["confirmed"] = true
			out := call(t, connect(t, fake.options(), nil), "fix_vulnerabilities", test.args)
			if test.code != "" && out["errorCode"] != test.code || test.stat != "" && out["status"] != test.stat {
				t.Fatalf("unexpected output %#v", out)
			}
			if test.want == nil {
				if len(fake.fixReqs) != 0 {
					t.Fatalf("fix must not run: %#v", fake.fixReqs)
				}
				return
			}
			if len(fake.fixReqs) != 1 || !reflect.DeepEqual(fake.fixReqs[0], *test.want) {
				t.Fatalf("fix request = %#v, want %#v", fake.fixReqs, *test.want)
			}
		})
	}
}

func TestFixVulnerabilitiesReportsFailures(t *testing.T) {
	t.Run("dirty working tree", func(t *testing.T) {
		fake := &fakeVulnerabilities{listErr: &VulnerabilityError{Code: ErrorCodeWorkingTreeDirty, Message: "Uncommitted changes.", Files: []string{"main.go"}}}
		out := call(t, connect(t, fake.options(), nil), "fix_vulnerabilities", map[string]any{"all": true, "confirmed": true})
		if out["errorCode"] != ErrorCodeWorkingTreeDirty || !reflect.DeepEqual(out["files"], []any{"main.go"}) || len(fake.fixReqs) != 0 {
			t.Fatalf("expected WORKING_TREE_DIRTY with files and no fix: %#v", out)
		}
	})
	t.Run("failure after the pull request was recorded", func(t *testing.T) {
		fake := &fakeVulnerabilities{
			list:   scanList(false, finding("CVE-2021-1111", "critical")),
			fixRes: &FixVulnerabilitiesResult{UpdatedFiles: []string{"go.mod"}, PullRequestID: 9, UndoCommand: "git checkout -- go.mod"},
			fixErr: &VulnerabilityError{Code: ErrorCodeRemediationFailed, Message: "Failed to write go.sum."},
		}
		out := call(t, connect(t, fake.options(), nil), "fix_vulnerabilities", map[string]any{"all": true, "confirmed": true})
		if out["errorCode"] != ErrorCodeRemediationFailed || out["retryAllowed"] != false || out["pullRequestId"] != float64(9) ||
			!reflect.DeepEqual(out["updatedFiles"], []any{"go.mod"}) || out["undoCommand"] != "git checkout -- go.mod" {
			t.Fatalf("expected a non-retryable failure with the written files: %#v", out)
		}
	})
	t.Run("one fix at a time", func(t *testing.T) {
		fake := &fakeVulnerabilities{}
		tools := &vulnerabilityTools{list: fake.List, fix: fake.Fix}
		tools.fixMu.Lock()
		defer tools.fixMu.Unlock()
		_, out, _ := tools.handleFix(context.Background(), confirmation{}, FixVulnerabilitiesInput{All: true, Confirmed: true})
		if out["status"] != "remediation_in_progress" || len(fake.listReqs) != 0 {
			t.Fatalf("expected remediation_in_progress: %#v", out)
		}
	})
}

func TestVulnerabilityInstructionsOnlyWithTools(t *testing.T) {
	for _, options := range []Options{{AccessToken: "test-token"}, (&fakeVulnerabilities{}).options()} {
		result := connect(t, options, nil).InitializeResult()
		has := strings.Contains(result.Instructions, "list_vulnerabilities")
		if has != (options.ListVulnerabilities != nil) {
			t.Fatalf("vulnerability instructions present=%v with callbacks=%v", has, options.ListVulnerabilities != nil)
		}
	}
	for _, required := range []string{"never retry a fix automatically", "never commit or push", "confirmation", "debricked scan", "repository_suggestions"} {
		if !strings.Contains(vulnerabilityInstructions, required) {
			t.Errorf("vulnerability instructions do not mention %q", required)
		}
	}
}
