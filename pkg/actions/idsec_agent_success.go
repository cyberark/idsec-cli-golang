package actions

import (
	"errors"
	"io"
	"iter"
	"os"

	"github.com/cyberark/idsec-cli-golang/pkg/agentmode"
	"github.com/cyberark/idsec-sdk-golang/pkg/common"
)

// agentSuccessLogger logs agent-mode output problems (to stderr) that are
// swallowed rather than returned.
var agentSuccessLogger = common.GetLogger("IdsecAgentSuccess", common.Unknown)

// writeAgentSuccess writes data as the single agent-mode success envelope on
// stdout. A marshal failure is returned as an INTERNAL_ERROR failure (nothing
// is written and the envelope is not claimed, so an error envelope can still
// follow). Any other write failure, e.g. a closed pipe, is logged and swallowed.
func writeAgentSuccess(data any, opts ...agentmode.SuccessOption) error {
	return writeAgentSuccessTo(os.Stdout, "result could not be serialized as JSON", false, data, opts...)
}

// writeAgentSuccessStrict is like writeAgentSuccess but returns non-marshal
// write errors (e.g. ENOSPC, EPIPE) unchanged instead of swallowing them, and
// uses the "schema could not be serialized as JSON" marshal message.
func writeAgentSuccessStrict(data any, opts ...agentmode.SuccessOption) error {
	return writeAgentSuccessTo(os.Stdout, "schema could not be serialized as JSON", true, data, opts...)
}

// writeAgentSuccessTo is the shared implementation: it writes the success
// envelope to w, maps a marshal failure to an INTERNAL_ERROR failure with
// redactedMsg, and either returns (returnWriteErr) or logs and swallows any
// other write error.
func writeAgentSuccessTo(w io.Writer, redactedMsg string, returnWriteErr bool, data any, opts ...agentmode.SuccessOption) error {
	err := agentmode.WriteSuccess(w, agentmode.NewSuccessEnvelope(data, opts...))
	if err == nil {
		return nil
	}
	if errors.Is(err, agentmode.ErrMarshal) {
		return agentmode.NewFailure(agentmode.CodeInternalError, err,
			agentmode.WithRedactedMessage(redactedMsg))
	}
	if returnWriteErr {
		return err
	}
	agentSuccessLogger.Warning("error writing success envelope: %v", err)
	return nil
}

// writeAgentList streams items as one list envelope (data array plus count) on
// stdout, logging a write failure or early stop along with the item count.
func writeAgentList(items iter.Seq[any]) {
	count, truncated, err := agentmode.StreamList(os.Stdout, items)
	if err != nil {
		agentSuccessLogger.Warning("error writing success envelope after %d item(s): %v", count, err)
	}
	if truncated {
		agentSuccessLogger.Warning("result list truncated after %d item(s): an item could not be serialized", count)
	}
}

// applyAgentQuery runs query against input. One result is returned as-is with
// no extra options; zero or several results are returned as an array (never
// nil) with a count option.
func applyAgentQuery(input any, query string, vars []queryVar) (any, []agentmode.SuccessOption, error) {
	vals, err := runGojqQuery(input, query, vars...)
	if err != nil {
		return nil, nil, err
	}
	if len(vals) == 1 {
		return vals[0], nil, nil
	}
	if vals == nil {
		vals = []any{}
	}
	return vals, []agentmode.SuccessOption{agentmode.WithCount(len(vals))}, nil
}

// writeAgentQuery evaluates query against input (never against the envelope)
// and writes the results as the success envelope. A failing query returns its
// error before anything is written to stdout. One result becomes data as-is;
// zero or several become a data array with count. opts are applied after the
// count, so callers can add e.g. a message.
func writeAgentQuery(input any, query string, vars []queryVar, opts ...agentmode.SuccessOption) error {
	data, qopts, err := applyAgentQuery(input, query, vars)
	if err != nil {
		return err
	}
	return writeAgentSuccess(data, append(qopts, opts...)...)
}

// writeAgentDryRun writes a dry-run envelope: data is {"dry_run": true,
// "plan": ...}. Without a query the plan is payload. With a query it is the
// query's result on payload (one result as-is; zero or several as an array
// with a top-level count). The dry_run wrapper always stays. opts carry e.g. a
// message.
func writeAgentDryRun(payload any, query string, vars []queryVar, opts ...agentmode.SuccessOption) error {
	plan := payload
	var qopts []agentmode.SuccessOption
	if query != "" {
		var err error
		plan, qopts, err = applyAgentQuery(payload, query, vars)
		if err != nil {
			return err
		}
	}
	return writeAgentSuccess(map[string]any{"dry_run": true, "plan": plan}, append(qopts, opts...)...)
}
