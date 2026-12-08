package proxy

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestBPSRestoresUniqueNamespacesAcrossProfiles(t *testing.T) {
	body := []byte(`{"model":"gpt-6-astra","input":[{"type":"additional_tools","tools":[{"type":"namespace","name":"collaboration","tools":[{"type":"function","name":"list_agents"}]},{"type":"namespace","name":"functions","tools":[{"type":"custom","name":"exec"}]}]},{"type":"function_call","id":"fc1","call_id":"call1","name":"list_agents","arguments":"{\"namespace\":\"business-data\"}"},{"type":"custom_tool_call","call_id":"call2","name":"exec","input":"private command"},{"type":"function_call_output","call_id":"call1","output":"private result"}]}`)
	for _, profile := range []auth.CodexBPSProfile{auth.BPSWord, auth.BPSExcel, auth.BPSSheets, auth.BPSPowerPoint} {
		t.Run(string(profile), func(t *testing.T) {
			wire, diagnostic, err := prepareCodexBPSBodyForProfile(body, "cache", false, false, nil, bpsProfile(profile))
			require.NoError(t, err)
			require.Equal(t, 2, diagnostic.ToolNamespaceRepair.Repaired)
			require.Equal(t, "collaboration", gjson.GetBytes(wire, "input.2.namespace").String())
			require.Equal(t, "functions", gjson.GetBytes(wire, "input.3.namespace").String())
			require.Equal(t, gjson.GetBytes(body, "input.1.arguments").Raw, gjson.GetBytes(wire, "input.2.arguments").Raw)
			require.Equal(t, gjson.GetBytes(body, "input.3").Raw, gjson.GetBytes(wire, "input.4").Raw)
			require.Equal(t, "call1", gjson.GetBytes(wire, "input.2.call_id").String())
			require.Zero(t, diagnoseToolProtocol(wire).MissingNamespaces)
			encoded, err := json.Marshal(diagnostic.ToolNamespaceRepair)
			require.NoError(t, err)
			require.NotContains(t, string(encoded), "private")
			require.NotContains(t, string(encoded), "list_agents")
			second, repair, err := repairBPSToolNamespaces(wire)
			require.NoError(t, err)
			require.Equal(t, wire, second)
			require.Zero(t, repair.Repaired)
		})
	}
}

func TestBPSNamespaceSkipDiagnosticsIdentifyCauseWithoutChangingCalls(t *testing.T) {
	for _, scenario := range []struct {
		name, tools, input, reason       string
		wantDeclarations, wantNamespaces int
		wantDefault                      bool
	}{
		{"ambiguous js", `[{"type":"namespace","name":"private-a","tools":[{"type":"function","name":"js"}]},{"type":"namespace","name":"private-b","tools":[{"type":"function","name":"js"}]}]`, `{"type":"function_call","name":"js","arguments":"private arguments"}`, "ambiguous_namespace", 2, 2, false},
		{"nested name", `[{"type":"namespace","name":"private-a","tools":[{"type":"function","function":{"name":"js","description":"private description"}}]}]`, `{"type":"function_call","name":"js"}`, "unsupported_declaration_shape", 1, 1, false},
		{"missing type", `[{"type":"namespace","name":"private-a","tools":[{"name":"js"}]}]`, `{"type":"function_call","name":"js"}`, "unsupported_declaration_shape", 1, 1, false},
		{"nested namespace", `[{"type":"namespace","name":"private-parent","tools":[{"type":"namespace","name":"private-child","tools":[{"type":"function","name":"js"}]}]}]`, `{"type":"function_call","name":"js"}`, "nested_namespace", 1, 1, false},
		{"wrong call kind", `[{"type":"namespace","name":"private-a","tools":[{"type":"custom","name":"js"}]}]`, `{"type":"function_call","name":"js"}`, "call_kind_mismatch", 1, 1, false},
		{"undeclared", `[]`, `{"type":"function_call","name":"js"}`, "declaration_not_found", 0, 0, false},
		{"valid default twin", `[{"type":"function","name":"js"},{"type":"namespace","name":"private-a","tools":[{"type":"function","name":"js"}]}]`, `{"type":"function_call","name":"js"}`, "default_namespace", 0, 0, true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			body := []byte(`{"tools":` + scenario.tools + `,"input":[` + scenario.input + `]}`)
			wire, diagnostic, err := repairBPSToolNamespaces(body)
			require.NoError(t, err)
			require.Equal(t, body, wire, "logging must not change ambiguous or unsupported calls")
			require.Zero(t, diagnostic.Repaired)
			require.Equal(t, 1, diagnostic.Unresolved, "legacy count remains compatible")
			require.Equal(t, 1, diagnostic.UnresolvedReasons[scenario.reason])
			if scenario.wantDefault {
				require.Equal(t, 1, diagnostic.DefaultNamespaceCalls)
				require.Zero(t, diagnostic.NeedsNamespaceReview)
				require.Empty(t, diagnostic.UnresolvedSamples)
			} else {
				require.Equal(t, 1, diagnostic.NeedsNamespaceReview)
				require.Len(t, diagnostic.UnresolvedSamples, 1)
				sample := diagnostic.UnresolvedSamples[0]
				require.Equal(t, "input[0]", sample.Path)
				require.Equal(t, "16cedf80ade01c62bdd1ae93", sample.NameHash)
				require.Equal(t, scenario.reason, sample.Issue)
				require.Equal(t, scenario.wantDeclarations, sample.DeclarationCount)
				require.Equal(t, scenario.wantNamespaces, sample.NamespaceCandidateCount)
				for _, declaration := range sample.Declarations {
					require.True(t, strings.HasPrefix(declaration.Path, "tools["))
					require.NotEmpty(t, declaration.EffectiveNamespaceHash)
				}
			}
			encoded, err := json.Marshal(diagnostic)
			require.NoError(t, err)
			require.NotContains(t, string(encoded), "private")
			require.NotContains(t, string(encoded), `"js"`)
		})
	}
}

func TestBPSNamespaceDefaultsDoNotHideUnresolvedJs(t *testing.T) {
	tools := `[{"type":"function","name":"default_tool"},{"type":"namespace","name":"one","tools":[{"type":"function","name":"js"}]},{"type":"namespace","name":"two","tools":[{"type":"function","name":"js"}]}]`
	body := []byte(`{"tools":` + tools + `,"input":[` + strings.Repeat(`{"type":"function_call","name":"default_tool"},`, 150) + `{"type":"function_call","name":"js"}]}`)
	wire, d, err := repairBPSToolNamespaces(body)
	require.NoError(t, err)
	require.Equal(t, body, wire)
	require.Equal(t, 151, d.Unresolved)
	require.Equal(t, 150, d.DefaultNamespaceCalls)
	require.Equal(t, 1, d.NeedsNamespaceReview)
	require.Len(t, d.UnresolvedSamples, 1)
	require.Equal(t, "input[150]", d.UnresolvedSamples[0].Path)
	require.Equal(t, "ambiguous_namespace", d.UnresolvedSamples[0].Issue)
}

func TestBPSNamespaceDiagnosticBoundsAndToolSearchPaths(t *testing.T) {
	var declarations, calls []string
	for index := 0; index < 12; index++ {
		for ns := 0; ns < 6; ns++ {
			declarations = append(declarations, fmt.Sprintf(`{"type":"namespace","name":"private-%d","tools":[{"type":"function","name":"private-%d"}]}`, ns, index))
		}
		calls = append(calls, fmt.Sprintf(`{"type":"function_call","name":"private-%d","arguments":"private arguments"}`, index))
	}
	body := []byte(`{"input":[{"type":"tool_search_output","tools":[` + strings.Join(declarations, ",") + `]},` + strings.Join(calls, ",") + `]}`)
	wire, d, err := repairBPSToolNamespaces(body)
	require.NoError(t, err)
	require.Equal(t, body, wire)
	require.Equal(t, 12, d.NeedsNamespaceReview)
	require.Len(t, d.UnresolvedSamples, 8)
	require.Equal(t, 4, d.OmittedUnresolvedSamples)
	for _, sample := range d.UnresolvedSamples {
		require.Equal(t, 6, sample.DeclarationCount)
		require.Equal(t, 6, sample.NamespaceCandidateCount)
		require.Len(t, sample.Declarations, 4)
		require.Equal(t, 2, sample.OmittedDeclarations)
		require.True(t, strings.HasPrefix(sample.Declarations[0].Path, "input[0].tools["))
	}
	encoded, err := json.Marshal(d)
	require.NoError(t, err)
	require.Less(t, len(encoded), 16384)
	require.NotContains(t, string(encoded), "private")
}

func TestBPSNamespaceDiagnosticExplainsScanTruncation(t *testing.T) {
	body := []byte(`{"tools":[` + strings.TrimSuffix(strings.Repeat(`{"type":"function","name":"js"},`, 4097), ",") + `],"input":[{"type":"function_call","name":"js"}]}`)
	wire, d, err := repairBPSToolNamespaces(body)
	require.NoError(t, err)
	require.Equal(t, body, wire)
	require.True(t, d.ScanTruncated)
	require.Equal(t, "declaration_limit", d.ScanTruncatedReason)
	require.Zero(t, d.Repaired)
}

func TestBPSNamespaceRepairDoesNotGuessOrOverwrite(t *testing.T) {
	for _, extra := range []string{
		`{"type":"function","name":"list_agents"}`,
		`{"type":"namespace","name":"other","tools":[{"type":"function","name":"list_agents"}]}`,
	} {
		body := []byte(fmt.Sprintf(`{"tools":[{"type":"namespace","name":"collaboration","tools":[{"type":"function","name":"list_agents"}]},%s],"input":[{"type":"function_call","name":"list_agents"},{"type":"function_call","name":"undeclared"},{"type":"custom_tool_call","name":"list_agents"},{"type":"function_call","name":"list_agents","namespace":"explicit"}]}`, extra))
		got, d, err := repairBPSToolNamespaces(body)
		require.NoError(t, err)
		require.Equal(t, body, got)
		require.Zero(t, d.Repaired)
		require.Equal(t, 3, d.Unresolved)
	}
}
