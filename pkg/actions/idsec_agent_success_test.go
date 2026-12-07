package actions

import (
	"errors"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/cyberark/idsec-cli-golang/pkg/agentmode"
)

func runAgent(t *testing.T, fn func()) (string, map[string]any) {
	t.Helper()
	setExecAgentMode(t, true)
	out := withCapturedOutput(fn)
	require.NotContains(t, out, "\x1b")
	return out, decodeOneObject(t, out)
}

func TestWriteAgentSuccess(t *testing.T) {
	var err error
	out, env := runAgent(t, func() {
		agentmode.AddWarning("careful")
		err = writeAgentSuccess(map[string]any{"a": 1}, agentmode.WithSuccessMessage("done"))
	})
	require.NoError(t, err)
	require.Equal(t, "success", env["status"])
	require.Equal(t, map[string]any{"a": 1.0}, env["data"])
	require.Equal(t, "done", env["message"])
	require.Equal(t, []any{"careful"}, env["warnings"])
	require.Equal(t, 1, strings.Count(out, "\n"))
	require.False(t, agentmode.ClaimEnvelope())
}

func TestWriteAgentSuccess_MarshalFailure(t *testing.T) {
	setExecAgentMode(t, true)
	var err error
	out := withCapturedOutput(func() { err = writeAgentSuccess(make(chan int)) })
	require.Empty(t, out)
	var f *agentmode.Failure
	require.ErrorAs(t, err, &f)
	require.Equal(t, agentmode.CodeInternalError, f.Code)
	require.True(t, f.Redacted)
	require.True(t, agentmode.ClaimEnvelope())
}

func TestWriteAgentList(t *testing.T) {
	_, env := runAgent(t, func() {
		agentmode.AddWarning("w")
		writeAgentList(slices.Values([]any{"a", "b"}))
	})
	require.Equal(t, []any{"a", "b"}, env["data"])
	require.Equal(t, 2.0, env["count"])
	require.Equal(t, []any{"w"}, env["warnings"])
	require.False(t, agentmode.ClaimEnvelope())
}

func TestWriteAgentQuery(t *testing.T) {
	input := map[string]any{"items": []any{1, 2, 3}}
	tests := []struct {
		name      string
		query     string
		wantData  any
		wantCount any
	}{
		{"zero", ".items[] | select(. > 9)", []any{}, 0.0},
		{"one", ".items | length", 3.0, nil},
		{"many", ".items[]", []any{1.0, 2.0, 3.0}, 3.0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var err error
			_, env := runAgent(t, func() { err = writeAgentQuery(input, tt.query, nil, agentmode.WithSuccessMessage("m")) })
			require.NoError(t, err)
			require.Equal(t, tt.wantData, env["data"])
			require.Equal(t, tt.wantCount, env["count"])
			require.Equal(t, "m", env["message"])
			require.False(t, agentmode.ClaimEnvelope())
		})
	}
}

func TestWriteAgentQuery_Vars(t *testing.T) {
	var err error
	_, env := runAgent(t, func() {
		err = writeAgentQuery(map[string]any{"a": 1}, ".a + $x", []queryVar{{name: "x", value: 2.0}})
	})
	require.NoError(t, err)
	require.Equal(t, 3.0, env["data"])
}

func TestWriteAgentQuery_Failure(t *testing.T) {
	setExecAgentMode(t, true)
	var err error
	out := withCapturedOutput(func() { err = writeAgentQuery(map[string]any{}, ".[", nil) })
	require.Error(t, err)
	require.Empty(t, out)
	require.True(t, agentmode.ClaimEnvelope())
}

func TestWriteAgentDryRun(t *testing.T) {
	payload := map[string]any{"items": []any{1, 2}}
	tests := []struct {
		name      string
		query     string
		wantPlan  any
		wantCount any
	}{
		{"no query", "", map[string]any{"items": []any{1.0, 2.0}}, nil},
		{"zero", ".items[] | select(. > 9)", []any{}, 0.0},
		{"one", ".items | length", 2.0, nil},
		{"many", ".items[]", []any{1.0, 2.0}, 2.0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var err error
			_, env := runAgent(t, func() {
				agentmode.AddWarning("w")
				err = writeAgentDryRun(payload, tt.query, nil, agentmode.WithSuccessMessage("dry"))
			})
			require.NoError(t, err)
			require.Equal(t, map[string]any{"dry_run": true, "plan": tt.wantPlan}, env["data"])
			require.Equal(t, tt.wantCount, env["count"])
			require.Equal(t, "dry", env["message"])
			require.Equal(t, []any{"w"}, env["warnings"])
			require.False(t, agentmode.ClaimEnvelope())
		})
	}
}

func TestWriteAgentDryRun_QueryFailure(t *testing.T) {
	setExecAgentMode(t, true)
	var err error
	out := withCapturedOutput(func() { err = writeAgentDryRun(map[string]any{}, ".[", nil) })
	require.Error(t, err)
	require.Empty(t, out)
	require.True(t, agentmode.ClaimEnvelope())
}

type failingWriter struct{ err error }

func (f failingWriter) Write([]byte) (int, error) { return 0, f.err }

func TestWriteAgentSuccessTo_WriteError(t *testing.T) {
	werr := errors.New("no space left on device")
	err := writeAgentSuccessTo(failingWriter{werr}, "schema could not be serialized as JSON", true, map[string]any{"a": 1})
	require.ErrorIs(t, err, werr)

	require.NoError(t, writeAgentSuccessTo(failingWriter{werr}, "x", false, map[string]any{"a": 1}))
}

func TestWriteAgentSuccessTo_MarshalFailure(t *testing.T) {
	var buf strings.Builder
	err := writeAgentSuccessTo(&buf, "schema could not be serialized as JSON", true, math.NaN())
	var f *agentmode.Failure
	require.ErrorAs(t, err, &f)
	require.True(t, f.Redacted)
	require.Equal(t, "schema could not be serialized as JSON", f.Message)
	require.Empty(t, buf.String())
}
