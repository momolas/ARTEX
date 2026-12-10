package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"

	actool "github.com/Autumn-27/norma/tool"
)

// --- planner write tools ---

// intentItem is one exploration direction of an add_intent batch/single call.
type intentItem struct {
	NotBefore    string            `json:"not_before"`
	Summary      string            `json:"summary"`
	AssetIDs     []json.RawMessage `json:"asset_ids"`
	ParentIDs    []json.RawMessage `json:"parent_ids"`
	Priority     int               `json:"priority"`
	HypothesisID json.RawMessage   `json:"hypothesis_id"`
	NewEvidence  string            `json:"new_evidence"`
	ReopenReason string            `json:"reopen_reason"`
	Gains        []json.RawMessage `json:"gains"`
	Consumes     []json.RawMessage `json:"consumes"`
	WaitForLease bool              `json:"wait_for_lease,omitempty"`
}

// addOneIntent creates one intent node, links its upstream lineage, and returns the id.
// Constraint: an intent may anchor only on confirmed knowledge — every parent_id must
// be an existing fact/finding node (cannot attach to other intents/goals/hints). Leave
// parent_ids empty for a top-level brand-new direction; it falls back to the origin
// fact. This enforces at the creation path that "every intent links to a fact node and
// is finding-driven rather than planned out of thin air".
func (t *ToolSet) addOneIntent(it intentItem) (int64, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("summary must not be empty")
	}
	if err := t.checkClosedHypothesis(it); err != nil {
		return 0, err
	}
	if err := t.checkActiveLeaseForNewIntent(it); err != nil {
		return 0, err
	}
	gateWarn, err := t.checkGateConstantIntent(it)
	if err != nil {
		return 0, err
	}
	capWarn, err := t.checkIntentCapabilities(it)
	if err != nil {
		return 0, err
	}
	// Validate anchors first (before creating the node, so a bad anchor leaves no orphan intent).
	parents := pidList(it.ParentIDs)
	for _, pidv := range parents {
		n, err := t.ts.GetNodeWithSources(pidv)
		if err != nil || n == nil {
			return 0, fmt.Errorf("parent_id %d does not exist in this task or directly related tasks: parent_ids must be ids of existing [fact/finding] nodes; leave parent_ids empty for a top-level brand-new direction", pidv)
		}
		if n.Kind != db.KindFact && n.Kind != db.KindFinding {
			return 0, fmt.Errorf("parent_id %d is a %q node and cannot anchor an intent: intents can only anchor on confirmed [fact/finding] nodes, not on intents/goals/hints; leave parent_ids empty for a top-level brand-new direction", pidv, n.Kind)
		}
	}
	priority := it.Priority
	if priority == 0 {
		priority = 5
	}
	anchors := pidList(it.AssetIDs)
	// Asset interception: if the assets bound to an intent hit the system's asset
	// interception rules, the intent is forbidden from being dispatched.
	if t.as != nil && len(anchors) > 0 {
		hits, err := t.as.CheckAssetsIntercept(t.taskID, anchors)
		if err != nil {
			return 0, fmt.Errorf("asset interception check failed: %w", err)
		}
		if len(hits) > 0 {
			var b strings.Builder
			fmt.Fprintf(&b, "the assets bound to intent \"%s\" failed the test-scope check; stop testing the related assets:", it.Summary)
			for _, h := range hits {
				fmt.Fprintf(&b, "\n - %s", h.Describe())
			}
			return 0, fmt.Errorf("%s", b.String())
		}
	}
	payload := map[string]any{"summary": it.Summary}
	if it.NotBefore != "" {
		payload["not_before"] = it.NotBefore
	}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	if len(it.Gains) > 0 {
		payload["gains"] = it.Gains
	}
	if len(it.Consumes) > 0 {
		payload["consumes"] = it.Consumes
	}
	if it.WaitForLease {
		payload["wait_for_lease"] = true
	}
	if capWarn != "" {
		payload["capability_shadow_warning"] = capWarn
	}
	if gateWarn != "" {
		payload["gate_constant_shadow_warning"] = gateWarn
	}
	id, err := t.ts.AddIntent(payload, priority, anchors, "planner")
	if err != nil {
		return 0, err
	}
	// upstream lineage: link each (validated) fact/finding parent → this intent, so
	// "multiple facts combine into one new intent" is expressible.
	for _, parent := range parents {
		_ = t.ts.Link(parent, db.RelDerivedFrom, id)
	}
	// a top-level intent (no explicit parent) connects to the origin fact, so every
	// intent still traces back to a fact node — at task start the only fact is the
	// origin, and the first intents derive from it.
	if len(parents) == 0 {
		if origin, _ := t.ts.OriginFactID(); origin > 0 {
			_ = t.ts.Link(origin, db.RelDerivedFrom, id)
		}
	}
	return id, nil
}

func (t *ToolSet) addIntent() actool.CoreTool {
	return t.writeExpTool("add_intent", "Generate [exploration directions] into the frontier and link them into the exploration graph. An intent is an open exploration direction, not a fixed type — describe freely in one summary sentence what to explore/verify/exploit.\n"+
		"★Batch preferred: put multiple new directions filtered in one round into the intents array in a single submission (saves round trips vs. one call per item). Returns an ids array, same length and order as intents (failed items get id=0, details in errors). For a single intent, omit intents and pass the top-level summary.\n"+
		"Stateful targets: check mutation_leases / lease_status before dispatching a competing mutating intent on an already-leased host (prefer read-only work, wait, or kill_work if stale).",
		obj(map[string]any{
			"intents":        map[string]any{"type": "array", "description": "[Prefer this] array of exploration directions to add, processed in order. Each element has the same fields as the top-level ones below (summary/asset_ids/parent_ids/priority). The returned ids match this array in length and order.", "items": map[string]any{"type": "object"}},
			"summary":        str("[single] one sentence describing this exploration direction: what to do + why. Just write the direction clearly; asset ids are not required."),
			"asset_ids":      map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "the [target asset ids] this direction tests/attacks (**pass whenever possible**, 0/1/many; these are asset ids from list_assets, not exploration node ids): which assets (sites/endpoints/parameters/hosts etc.) this direction targets. Whenever the direction revolves around concrete assets, be sure to pass them — it is the structured marker of 'which targets this exploration hits', used for coverage dedup and linking the intent into the asset lineage. Leave empty only for pure global recon with truly no concrete target assets."},
			"not_before":     str("Optional RFC3339 time; do not execute this intent before it is due."),
			"parent_ids":     map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "upstream anchor ids (optional, 0/1/many): which [confirmed fact/finding] nodes this direction is synthesized from. **Only existing fact/finding node ids may be passed — not intents/goals/hints** — an intent must anchor on confirmed knowledge, finding-driven rather than planned out of thin air. Pass several when multiple facts jointly produce one new intent; leave empty for a top-level brand-new recon direction (it is automatically attached to the task's origin fact)."},
			"priority":       intp("priority 0-10, default 5"),
			"hypothesis_id":  idp("optional: hypothesis node id this intent tests"),
			"new_evidence":   str("required when reopening a closed hypothesis"),
			"reopen_reason":  str("required when reopening a closed hypothesis"),
			"gains":          map[string]any{"type": "array", "description": "capabilities this intent aims to acquire (capability ids or {verb,object} objects)", "items": map[string]any{}},
			"consumes":       map[string]any{"type": "array", "description": "capabilities this intent depends on (capability ids or {verb,object} objects)", "items": map[string]any{}},
			"wait_for_lease": map[string]any{"type": "boolean", "description": "set true when queuing a mutating intent intentionally onto a host with an active mutation lease so the worker calls wait_for_lease first"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Intents    []intentItem `json:"intents"`
				intentItem              // single mode: top-level summary/asset_ids/parent_ids/priority
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Intents) > 0
			items := a.Intents
			if !batch {
				items = []intentItem{a.intentItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			createdAny := false
			for i, it := range items {
				id, err := t.addOneIntent(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				createdAny = true
			}

			// A human drops an intent directly via the main agent → if the task is done
			// (the goalless branch with no open goals), pull it back to running so a
			// worker can claim this intent. resumeTask is wired only by the main agent's
			// Chat (SetResumeTask); the planner's ToolSet has nil, so this section is a
			// no-op when the planner itself calls add_intent and doesn't disturb its
			// normal intent production. The intent node is already created above (open),
			// so it won't be misjudged as drained on revival.
			if createdAny && t.resumeTask != nil {
				t.resumeTask()
			}

			if !batch { // single: keep the original return
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("intent created: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

// SetTrafficProofChecker wires a live capture-store verifier used by prove_goal
// when checking a finding's bound traffic_ref. Returning an error fails closed.
func (t *ToolSet) SetTrafficProofChecker(fn func(ctx context.Context, trafficID string) (bool, error)) {
	t.trafficProofChecker = fn
}

// normalizeOperatorMatchText collapses runs of whitespace and lowercases text
// so prove_goal can verify that an operator_input fact's summary is contained
// in its verified human-message evidence without extrapolating new claims.
func normalizeOperatorMatchText(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

func (t *ToolSet) proveGoal() actool.CoreTool {
	return t.writeExpTool("prove_goal", "Call when you judge that a finding/fact proves a goal met: links the evidence node to the goal node and marks the goal met. Evidence must belong to this task (facts or findings from linked tasks cannot close this task's goals). A finding closes a goal ONLY when it has at least one server-verified bound traffic_ref whose host matches the finding's asset (recomputed from current bindings, so a later bind_finding_traffic counts); an unbound finding stays recorded and visible but cannot close a goal. Non-HTTP goals (TCP, DNS, cloud without packets) can close with an observed task-scoped tool_output fact tied to a recorded tool_result activity in this task, or an observed operator_input fact that quotes a human message in this task. Facts with missing, unverified, or legacy provenance fail closed. A finding whose triage status is false_positive, duplicate, or ignored is refused. Any other evidence is refused and the goal stays open.",
		obj(map[string]any{
			"goal_id":     idp("goal node id"),
			"evidence_id": idp("id of the finding/fact node that proves it"),
			"reason":      str("why this evidence satisfies the goal"),
		}, "goal_id", "evidence_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				GoalID     json.RawMessage `json:"goal_id"`
				EvidenceID json.RawMessage `json:"evidence_id"`
				Reason     string          `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			goal, ev := pid(a.GoalID), pid(a.EvidenceID)
			if goal == 0 || ev == 0 {
				return actool.Errorf("goal_id and evidence_id are required"), nil
			}
			goalNode, err := t.ts.GetNode(goal)
			if err != nil || goalNode == nil || goalNode.Kind != db.KindGoal {
				return actool.Errorf("goal_id must be a goal node of this task (related-task goals are read-only)"), nil
			}
			// Task-local only: evidence from a linked/source task must never close this task's goal.
			evidenceNode, err := t.ts.GetNode(ev)
			if err != nil || evidenceNode == nil || (evidenceNode.Kind != db.KindFact && evidenceNode.Kind != db.KindFinding) {
				return actool.Errorf("evidence_id must be a fact/finding node of this task (evidence from linked tasks cannot close this task's goals)"), nil
			}
			// A fact proves a goal only when it was directly observed AND carries
			// server-verified task-scoped provenance (#124, F5, #602): missing,
			// unverified, or retired provenance fails closed and keeps the goal open.
			cp, isCap := isCapabilityNode(evidenceNode)
			if isCap && !cp.Verified {
				return actool.Errorf(fmt.Sprintf("prove_goal refused: capability #%d is unverified (requires a proving finding, fact, or traffic reference)", ev)), nil
			}
			if evidenceNode.Kind == db.KindFact && !isCap {
				var fp map[string]any
				_ = json.Unmarshal(evidenceNode.Payload, &fp)
				provRaw, _ := fp["provenance"].(string)
				prov := strings.ToLower(strings.TrimSpace(provRaw))
				switch prov {
				case factProvenanceOperator, factProvenanceRecorded:
					// Allowed provenances; validated against source and task activity below.
				case factProvenanceUnverified:
					note, _ := fp["provenance_note"].(string)
					if note == "" {
						note = "its evidence is not tied to a recorded activity"
					}
					return actool.Errorf(fmt.Sprintf("prove_goal refused: fact %d is unverified (%s). Goal %d stays open: use a verified finding, a task-scoped observed tool_output fact tied to recorded tool_result activity, or a fact backed by a recorded operator message.", ev, note, goal)), nil
				default:
					return actool.Errorf(fmt.Sprintf("prove_goal refused (fail-closed): fact %d has missing or unverified provenance %q. Goal %d stays open: prove it with a verified finding, a task-scoped observed tool_output fact tied to recorded tool_result activity, or an operator_input fact.", ev, provRaw, goal)), nil
				}
				confidence, _ := fp["confidence"].(string)
				if strings.ToLower(strings.TrimSpace(confidence)) != "observed" {
					if confidence == "" {
						confidence = "none"
					}
					return actool.Errorf(fmt.Sprintf("prove_goal refused: fact %d has confidence %q, and a fact proves a goal only when its confidence is \"observed\". Goal %d stays open: prove it with a finding backed by verified bound traffic, a task-scoped observed tool_output fact, or an operator_input fact.", ev, confidence, goal)), nil
				}
				sourceRaw, _ := fp["source"].(string)
				source := strings.ToLower(strings.TrimSpace(sourceRaw))
				// A fact whose declared source is the target's own response is not
				// authoritative (#124, F4): the target could have planted it.
				if source == factSourceTargetResponse {
					return actool.Errorf(fmt.Sprintf("prove_goal refused: fact %d has source \"target_response\" (its content comes from the target, which could have planted it), and such a fact never proves a goal. Goal %d stays open: prove it with a finding backed by verified bound traffic or with a verified task-scoped tool_output/operator_input fact.", ev, goal)), nil
				}
				// Verify source matches provenance and references an actual activity of THIS task.
				var wantOperator bool
				switch {
				case source == factSourceOperatorInput && prov == factProvenanceOperator:
					wantOperator = true
				case source == factSourceToolOutput && prov == factProvenanceRecorded:
					wantOperator = false
				default:
					return actool.Errorf(fmt.Sprintf("prove_goal refused (fail-closed): fact %d source %q with provenance %q cannot prove a goal. Goal %d stays open: use a verified finding, a task-scoped recorded tool_output fact, or an operator_input fact.", ev, sourceRaw, provRaw, goal)), nil
				}
				var actID int64
				if rawID, ok := fp["provenance_activity_id"].(float64); ok && rawID > 0 {
					actID = int64(rawID)
				}
				okAct, err := t.ts.ActivityMatchesProvenance(actID, wantOperator)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("prove_goal refused (fail-closed): fact %d activity verification unavailable (%v). Goal %d stays open.", ev, err, goal)), nil
				}
				if !okAct {
					return actool.Errorf(fmt.Sprintf("prove_goal refused (fail-closed): fact %d is not backed by a matching recorded activity in this task. Goal %d stays open.", ev, goal)), nil
				}
				// Every evidence line of a tool_output fact must be in the tool
				// result it is tied to, checked again here so a fact stored
				// before that rule, or by any other path, cannot carry free text.
				if !wantOperator {
					evidenceRaw, _ := fp["evidence"].(string)
					quoted, fits := factQuotedLines(evidenceRaw)
					holds, err := t.ts.ToolResultContainsQuotedLines(actID, quoted)
					if err != nil {
						return actool.Errorf(fmt.Sprintf("prove_goal refused (fail-closed): fact %d evidence verification unavailable (%v). Goal %d stays open.", ev, err, goal)), nil
					}
					if !fits || len(quoted) == 0 || !holds {
						return actool.Errorf(fmt.Sprintf("prove_goal refused (fail-closed): a line of fact %d's evidence is not in the tool result it is tied to. Goal %d stays open: record a fact whose every evidence line quotes that tool output verbatim.", ev, goal)), nil
					}
				}
				// For operator_input facts, prevent a benign real operator quote in
				// evidence from smuggling an unrelated summary claim (e.g. "admin access
				// granted"): the normalized summary must appear inside the verified
				// operator evidence quote. tool_output paths stay unchanged.
				if source == factSourceOperatorInput {
					summaryRaw, _ := fp["summary"].(string)
					evidenceRaw, _ := fp["evidence"].(string)
					normSummary := normalizeOperatorMatchText(summaryRaw)
					normEvidence := normalizeOperatorMatchText(evidenceRaw)
					if normSummary == "" || normEvidence == "" || !strings.Contains(normEvidence, normSummary) {
						return actool.Errorf(fmt.Sprintf("prove_goal refused (fail-closed): operator_input fact %d summary %q is not contained in its verified operator evidence quote. Goal %d stays open: quote the operator's actual statement in summary without extrapolating.", ev, summaryRaw, goal)), nil
					}
				}
			}
			if evidenceNode.Kind == db.KindFinding {
				triage := findingPayloadStatus(evidenceNode)
				if findingTriageBlocksGoal(triage) {
					return actool.Errorf(fmt.Sprintf("prove_goal refused: finding %d has status %q, and a false_positive, duplicate, or ignored finding never proves a goal. Goal %d stays open: prove it with a confirmed finding or with an observed fact.", ev, triage, goal)), nil
				}
			}
			// A finding closes a goal only when server-side verification confirms at least
			// one bound traffic_ref matching the finding's asset host (#124, P4.3).
			// Lookup errors fail closed; unbound findings remain saved and visible.
			if evidenceNode.Kind == db.KindFinding {
				check, err := t.ts.VerifyFindingProofForNode(ctx, evidenceNode.ID, t.trafficProofChecker)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("prove_goal refused (fail-closed): finding %d proof verification unavailable (%v). Goal %d stays open.", ev, err, goal)), nil
				}
				if !check.Proven {
					return actool.Errorf(fmt.Sprintf("prove_goal refused: finding %d cannot close goal %d (%s). The finding remains recorded and visible; bind at least one verified traffic_ref matching the finding's asset via bind_finding_traffic, or for non-HTTP goals prove with an observed tool_output fact tied to a recorded tool_result or an operator_input fact backed by a recorded operator message. Goal %d stays open.", ev, goal, check.Reason, goal)), nil
				}
			}
			_ = t.ts.Link(ev, db.RelProves, goal)
			_ = t.ts.SetNodeState(goal, "met")
			// Each time a goal is marked met, check whether [all goals] of this task are
			// met; if so, automatically judge the task complete (set GoalMet) — no need to
			// rely on the model explicitly calling goal_met.
			if goals, err := t.ts.ListByKind(db.KindGoal, 1000); err == nil && len(goals) > 0 {
				allMet := true
				for _, g := range goals {
					if g.State != "met" {
						allMet = false
						break
					}
				}
				if allMet {
					blocker, ferr := t.coverageFrontierBlocker()
					if ferr != nil {
						return actool.Errorf(fmt.Sprintf("goal %d marked met, but coverage frontier check failed (%v); task stays open", goal, ferr)), nil
					}
					if blocker != "" {
						return actool.Text(fmt.Sprintf("goal %d marked met; task stays open because %s", goal, blocker)), nil
					}
					t.GoalMet = true
					t.Reason = fmt.Sprintf("all %d goals are met (last triggered by goal %d)", len(goals), goal)
					return actool.Text(fmt.Sprintf("goal %d marked met; all goals of this task are met — the task is automatically judged complete", goal)), nil
				}
			}
			return actool.Text(fmt.Sprintf("goal %d marked met", goal)), nil
		})
}

func (t *ToolSet) goalMet() actool.CoreTool {
	return t.writeExpTool("goal_met", "[End the entire task immediately] - succeeds only when the task has no open goal nodes (a task with no formal goal nodes, or after every goal is already marked met). If any goal is still open, this tool refuses and keeps the task open: prove each open goal with prove_goal(goal_id, evidence_id, reason), which completes the task automatically once the last goal is met. Do not call goal_met just to end a planning round when waiting on workers or dispatching 0 intents.",
		obj(map[string]any{"reason": str("grounds for completion (must be evidence that the goals are truly met, not a round-ending reason like 'no new directions this round')")}, "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Reason string }
			_ = json.Unmarshal(in, &a)
			// goal_met ends the task only when no goal node is open (#124, F5). A task
			// without goal nodes keeps the old behavior.
			if isRouteExhaustionClaim(a.Reason) {
				if gerr := missingDiscoveryCoverageErrorForClaim(t.ts, a.Reason); gerr != nil {
					return actool.Errorf(gerr.Error()), nil
				}
			}
			goals, err := t.ts.ListByKind(db.KindGoal, 1000)
			if err != nil {
				return actool.Errorf("goal_met refused: the goals of this task could not be read (" + err.Error() + "); the task stays open"), nil
			}
			open := 0
			for _, g := range goals {
				if g.State != "met" {
					open++
				}
			}
			if open > 0 {
				return actool.Errorf(fmt.Sprintf("goal_met refused: %d of %d goals of this task are still open; the task stays open. Prove each one with prove_goal(goal_id, evidence_id, reason): the task completes automatically when its last goal is marked met.", open, len(goals))), nil
			}
			blocker, ferr := t.coverageFrontierBlocker()
			if ferr != nil {
				return actool.Errorf("goal_met refused (fail-closed): coverage frontier check failed (" + ferr.Error() + "); the task stays open"), nil
			}
			if blocker != "" {
				return actool.Errorf("goal_met refused: " + blocker), nil
			}
			t.GoalMet = true
			t.Reason = a.Reason
			return actool.Text("acknowledged: goal marked met"), nil
		})
}

// --- worker write tools ---

func (t *ToolSet) addFinding() actool.CoreTool {
	return writeTool("report_finding", "Record a confirmed finding, with evidence providing verifiable proof such as command output and logs. In a task context, pass the current intent_id. The returned finding_id is the standalone finding record ID; finding_node_id is the exploration node ID (the first line keeps that node number). A finding without bound traffic stays recorded and visible, but cannot close a goal via prove_goal until verified traffic matching its asset host is bound (for non-HTTP goals, prove with an observed tool_output fact tied to a recorded tool_result or an operator_input fact backed by a recorded operator message).", obj(map[string]any{
		"vulnclass": str("vulnerability class"), "name": str("vulnerability name"), "severity": str("critical|high|medium|low"), "summary": str("finding summary"),
		"intent_id": idp("the current task's intent id"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "affected asset ids"},
		"evidence":         str("evidence/PoC text"),
		"evidence_hint_id": idp("optional: the hint node ID in this task corresponding to this finding; automatically carries its structured traffic_refs; cannot reference an inherited hint or another finding's hint"),
		"traffic_refs": map[string]any{"type": "array", "description": "optional; for HTTP/HTTPS findings, first search and verify entry by entry that the requests/responses actually support the finding's conclusion, then fill in real IDs in reproduction order. For TCP and other non-HTTP findings, or when nothing was captured or no exact record is found, omit or pass [] — it does not block reporting; explain why in evidence and provide other verifiable evidence. Don't guess IDs, infer association by domain/time, or re-probe just to pad the packet count. Roles: baseline = normal control / proof = vulnerability proof / verification = supplementary verification / supporting = auxiliary evidence.",
			"items": obj(map[string]any{"traffic_id": str("a real traffic ID returned by traffic_search"), "role": map[string]any{"type": "string", "enum": []string{"baseline", "proof", "verification", "supporting"}}, "note": str("how this traffic supports the finding's conclusion")}, "traffic_id")},
		"counterevidence":      str("optional: what you tested that did not work (variants, paths, or bypasses that were blocked or came back negative). Fill it when your confidence is not high; omitting it never blocks reporting."),
		"confidence_rationale": str("optional: why the conclusion holds (which observation rules out the benign explanation). Fill it when your confidence is not high; omitting it never blocks reporting."),
		"force_register":       map[string]any{"type": "boolean", "description": "optional: register even though the advisory duplicate check would suppress this finding. Use it only after a suppression when the new evidence is in fact a distinct defect (different endpoint, parameter or root cause); the suppression answer says so and names the finding it matched."},
	}, "vulnclass", "severity", "summary"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			VulnClass, Name, Severity, Summary, Evidence string
			Counterevidence                              string            `json:"counterevidence"`
			ConfidenceRationale                          string            `json:"confidence_rationale"`
			ForceRegister                                bool              `json:"force_register"`
			IntentID                                     json.RawMessage   `json:"intent_id"`
			AssetIDs                                     []json.RawMessage `json:"asset_ids"`
			TrafficRefs                                  []db.TrafficRef   `json:"traffic_refs"`
			EvidenceHintID                               json.RawMessage   `json:"evidence_hint_id"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if t.ts == nil {
			return actool.Errorf("report_finding requires a task context; from a platform conversation, hand the finding to the corresponding task via add_task_hint with the existing traffic_refs in the hint, and let the task agent register it. Already-registered findings can be bound later via bind_finding_traffic."), nil
		}
		// Auto-binding off: ignore the evidence params instead of rejecting the call.
		// stripTrafficParameters already removes them from the advertised schema, but
		// models routinely emit fields anyway — failing here would discard a confirmed
		// finding over a stray parameter. The success path below reports evidence_status
		// "not_bound" with the "off; link manually on the page" note, which is what the
		// caller needs.
		if !findingTrafficBindingEnabled() {
			a.TrafficRefs, a.EvidenceHintID = nil, nil
		}
		// A model routinely emits "evidence_hint_id": 0 (or null/"") meaning "absent",
		// or passes a stale/non-hint node ID. Because evidence_hint_id is optional and
		// findings without bound traffic are valid (the report agent binds traffic later),
		// a stale or non-local hint ID must degrade cleanly to whatever valid explicit
		// traffic_refs were passed (including none) instead of discarding the finding (#550).
		hintID := pid(a.EvidenceHintID)
		var ignoredHintNote string
		refs, err := t.findingRefsFromHint(hintID, a.TrafficRefs)
		if err != nil {
			if errors.Is(err, errEvidenceHintNotFound) {
				degraded, derr := db.NormalizeTrafficRefs(a.TrafficRefs)
				if derr != nil {
					return actool.Errorf(derr.Error()), nil
				}
				refs = degraded
				ignoredHintNote = fmt.Sprintf("Ignored stale or non-local evidence_hint_id=%d; finding recorded without hint references.", hintID)
			} else if degraded, derr := db.NormalizeTrafficRefs(a.TrafficRefs); derr == nil && len(degraded) > 0 {
				refs = degraded
			} else {
				return actool.Errorf(err.Error()), nil
			}
		}
		input := db.RecordFindingInput{TaskID: t.taskID, ExplorationID: t.ts.ID(), IntentID: pid(a.IntentID), VulnClass: a.VulnClass, Name: a.Name, Severity: a.Severity, Summary: a.Summary, Evidence: a.Evidence, Worker: t.worker, AssetIDs: pidList(a.AssetIDs), Counterevidence: a.Counterevidence, ConfidenceRationale: a.ConfidenceRationale}
		// Advisory dedup (agent/triage.go): a decision model answers "same defect as
		// an already registered finding?" in one small request instead of a
		// main-model turn. A confident duplicate is not registered a second time —
		// the caller is told which finding to extend. Every failure path (no client,
		// no existing findings, transport error, low confidence) falls through to
		// the normal registration below.
		//
		// force_register is the way back out of a wrong suppression: without it the
		// advice "register it again if it is distinct" is unactionable, because the
		// retry hits the same check and is suppressed again.
		if a.ForceRegister {
			slog.Info("[triage] override: force_register set, registering without duplicate check", "candidate", a.Name)
		} else if dup, ok := t.fingerprintDuplicate(input); ok {
			res := map[string]any{
				"duplicate_of_finding_id":      dup.FindingID,
				"duplicate_of_finding_node_id": dup.NodeID,
				"dedup_source":                 "fingerprint",
				"fingerprint":                  dup.Fingerprint,
				"evidence_status":              "duplicate_not_registered",
				"note": fmt.Sprintf("Deterministic fingerprint (%s) matched already registered finding_id %d (exploration node %d), so no new finding was created. "+
					"To extend that finding with new evidence, call update_finding_report with finding_id=%d (it addresses the NODE id, not the findings-table id). "+
					"If the new evidence is in fact a distinct defect (different endpoint, parameter or root cause), call report_finding again with force_register=true.",
					dup.Fingerprint, dup.FindingID, dup.NodeID, dup.NodeID),
			}
			raw, _ := json.Marshal(res)
			return actool.Text(fmt.Sprintf("finding matched existing finding_id %d (node %d, fingerprint %s) — not registered again\n%s", dup.FindingID, dup.NodeID, dup.Fingerprint, raw)), nil
		} else if ans, ok := t.triageDuplicate(ctx, input); ok && triageDuplicateHit(ans) {
			res := map[string]any{
				"duplicate_of_finding_id":      ans.DuplicateOf,
				"duplicate_of_finding_node_id": ans.DuplicateOfNode,
				"triage_confidence":            ans.Confidence,
				"evidence_status":              "duplicate_not_registered",
				"note": fmt.Sprintf("Triage matched this finding to already registered finding_id %d (exploration node %d), so no new finding was created. "+
					"To extend that finding, call update_finding_report with finding_id=%d (it addresses the NODE id, not the findings-table id). "+
					"If the new evidence is in fact a distinct defect (different endpoint, parameter or root cause), call report_finding again with force_register=true.",
					ans.DuplicateOf, ans.DuplicateOfNode, ans.DuplicateOfNode),
			}
			raw, _ := json.Marshal(res)
			return actool.Text(fmt.Sprintf("finding matched to existing finding_id %d (node %d, triage confidence %.2f) — not registered again\n%s", ans.DuplicateOf, ans.DuplicateOfNode, ans.Confidence, raw)), nil
		}
		var recorded *db.RecordedFinding
		if t.findingRecorder != nil {
			recorded, err = t.findingRecorder.Record(ctx, input, refs)
		} else if len(refs) > 0 {
			return actool.Errorf("traffic evidence store unavailable; the finding was NOT registered"), nil
		} else {
			recorded, err = t.ts.RecordFinding(ctx, input)
		}
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if t.notifyFinding != nil {
			iid := input.IntentID
			if iid <= 0 {
				iid = t.ownerNode
			}
			t.notifyFinding(iid, a.Summary)
		}
		if t.notify != nil {
			t.notify()
		}
		t.writes.Findings++
		// Keep the first line's node-ID contract for existing reporter triggers.
		for i := range recorded.Traffic.Bindings {
			recorded.Traffic.Bindings[i].Snapshot.ReqHead = ""
			recorded.Traffic.Bindings[i].Snapshot.RespHead = ""
		}
		result := struct {
			*db.RecordedFinding
			EvidenceStatus string `json:"evidence_status"`
			EvidenceNote   string `json:"evidence_note,omitempty"`
		}{RecordedFinding: recorded, EvidenceStatus: "bound"}
		if len(recorded.Traffic.Bindings) == 0 {
			result.EvidenceStatus = "not_bound"
			result.EvidenceNote = "Finding saved without bound traffic (recorded and visible, but cannot close a goal via prove_goal until verified traffic matching its asset is bound). Bind verified HTTP traffic via bind_finding_traffic or the findings page; for non-HTTP goals, prove the goal with an observed tool_output fact tied to a recorded tool_result or an operator_input fact backed by a recorded operator message. Do not create the finding again."
			if !findingTrafficBindingEnabled() {
				result.EvidenceNote = "Finding saved without bound traffic. Automatic agent traffic binding is off: this finding remains visible but cannot close a goal unless traffic is bound manually later (or a non-HTTP goal is proven with an observed tool_output fact tied to a recorded tool_result or an operator_input fact backed by a recorded operator message)."
			}
		}
		if ignoredHintNote != "" {
			if result.EvidenceNote != "" {
				result.EvidenceNote = ignoredHintNote + " " + result.EvidenceNote
			} else {
				result.EvidenceNote = ignoredHintNote
			}
		}
		raw, _ := json.Marshal(result)
		return actool.Text(fmt.Sprintf("finding recorded: %d\n%s", recorded.NodeID, raw)), nil
	})
}

// recordFact writes a general exploration RESULT/conclusion (not a vuln, not a
// new asset) into the EXPLORATION graph, chained to the intent that produced it.
// This is the home for observations and — importantly — negative results
// ("port closed", "param not injectable", "no login found"). Such conclusions
// must NOT be stuffed into the asset graph via upsert_asset.
// factItem is one fact of a record_fact batch/single call.
type factItem struct {
	Outcome          string                `json:"outcome"`
	Checkpoint       string                `json:"checkpoint"`
	RevisitCondition string                `json:"revisit_condition"`
	TestDimension    string                `json:"test_dimension"`
	ObservationScope *FactObservationScope `json:"observation_scope,omitempty"`
	Summary          string                `json:"summary"`
	Detail           string                `json:"detail"`
	Evidence         string                `json:"evidence"`   // one line of key evidence (command + key output lines) supporting the conclusion, for later verification
	Confidence       string                `json:"confidence"` // observed (seen directly) | inferred (inferred from phenomena)
	Source           string                `json:"source"`     // where the content came from, one of factSources; empty = inference
	IntentID         json.RawMessage       `json:"intent_id"`
	AssetIDs         []json.RawMessage     `json:"asset_ids"`
	TestedAssetIDs   []json.RawMessage     `json:"tested_asset_ids"`
}

// Fact sources (#124, F4): where a fact's content came from, as declared by the
// agent that recorded it. The writer itself is the node's origin column, set by
// the server, never by this field.
const (
	factSourceTargetResponse  = "target_response"   // content the target itself returned (pages, headers, error bodies)
	factSourceToolOutput      = "tool_output"       // a tool's own result about the target (port states, scanner verdicts)
	factSourceThirdPartyIntel = "third_party_intel" // external sources: OSINT, CVE databases, public reports
	factSourceOperatorInput   = "operator_input"    // given by the human operator
	factSourceInference       = "inference"         // the agent's own reasoning; the default
)

var factSources = []string{factSourceTargetResponse, factSourceToolOutput, factSourceThirdPartyIntel, factSourceOperatorInput, factSourceInference}

// Fact provenance (#124, row 1): the source above is declared by the agent, so
// on its own it cannot distinguish an observation from a claim. The server ties
// each fact to a recorded activity of its intent and stores the result beside
// the payload; only a tie (or an explicit operator statement) is authoritative.
const (
	factProvenanceRecorded   = "recorded_activity" // evidence quoted from this intent's activity
	factProvenanceOperator   = "operator_input"    // told to the agent by the human operator
	factProvenanceUnverified = "unverified"        // evidence is missing or its source is uncertain
)

// FactTrafficLookup is the legacy shared capture lookup accepted by SetFactTraffic.
type FactTrafficLookup interface {
	ResponseContaining(lines []string, fromTS, toTS int64) (id string, ok bool, err error)
}

// factEvidenceMinRunes keeps trivial fragments (a bare tool name, "200 OK")
// from tying a fact to unrelated activity. A real evidence line quotes the
// output; a paraphrase matches nothing, which fails safe (unverified, not
// authoritative).
const factEvidenceMinRunes = 12

// factEvidenceMaxLines bounds the lookup cost of one record_fact item.
const factEvidenceMaxLines = 20

// factEvidenceLines splits a fact's one-line evidence into the substantive lines
// the server can look for verbatim in the intent's recorded activity.
func factEvidenceLines(evidence string) []string {
	out := make([]string, 0, 4)
	seen := map[string]bool{}
	for raw := range strings.SplitSeq(evidence, "\n") {
		line := strings.TrimSpace(raw)
		if len([]rune(line)) < factEvidenceMinRunes || seen[line] {
			continue
		}
		seen[line] = true
		out = append(out, line)
		if len(out) == factEvidenceMaxLines {
			break
		}
	}
	return out
}

// factQuotedLines returns every non-blank line of a fact's evidence, trimmed,
// once each. A tool_output fact is tied to a tool result only when that result
// holds all of them (db.EvidenceLinesIn). ok is false when the evidence has
// more than factEvidenceMaxLines such lines.
func factQuotedLines(evidence string) (lines []string, ok bool) {
	seen := map[string]bool{}
	for raw := range strings.SplitSeq(evidence, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || seen[line] {
			continue
		}
		seen[line] = true
		lines = append(lines, line)
	}
	return lines, len(lines) <= factEvidenceMaxLines
}

// factProvenance can identify an activity in this intent. A shared-recorder
// text match cannot establish which task sent an exchange.
func (t *ToolSet) factProvenance(source, evidence string, intent int64) (status string, activityID int64, note string) {
	if intent <= 0 || t.ts == nil {
		return factProvenanceUnverified, 0, "no intent was recorded, so no activity could corroborate the evidence"
	}
	lines := factEvidenceLines(evidence)
	if len(lines) == 0 {
		return factProvenanceUnverified, 0, "evidence is missing or too short to quote a recorded activity; a fact proves a goal only when its evidence is tied to one"
	}
	if source == factSourceOperatorInput {
		id, err := t.ts.OperatorActivityContainingQuote(intent, strings.TrimSpace(evidence))
		if err != nil || id == 0 {
			return factProvenanceUnverified, 0, "the evidence does not quote a verified operator message in this intent"
		}
		return factProvenanceOperator, id, ""
	}
	if source == factSourceToolOutput {
		quoted, fits := factQuotedLines(evidence)
		if !fits {
			return factProvenanceUnverified, 0, fmt.Sprintf("evidence has more than %d lines; quote only the few output lines that prove the fact, each exactly as the tool printed it", factEvidenceMaxLines)
		}
		id, _, ok, echoed, incomplete, err := t.ts.ToolResultActivityContainingEvidence(intent, lines, quoted)
		if err != nil {
			return factProvenanceUnverified, 0, "the recorded tool activity could not be read, so the evidence is unverified"
		}
		if echoed {
			return factProvenanceUnverified, 0, "the quoted tool output also appears in the input of an earlier tool call of this task (a heredoc, echo, printf, or a file written and read back), and text written into a tool's input is not an observation; quote output the tool produced, not text it was given"
		}
		if incomplete {
			return factProvenanceUnverified, 0, "a line of the evidence is not in the recorded tool_result that holds the rest: every evidence line must quote that one tool output verbatim (a line under 12 characters must be a whole output line); put the command and any commentary in detail, not in evidence"
		}
		if !ok {
			return factProvenanceUnverified, 0, "evidence does not quote any line of this intent's recorded tool_result activity; quote the tool output verbatim instead of paraphrasing it"
		}
		return factProvenanceRecorded, id, ""
	}
	id, _, ok, err := t.ts.ActivityContainingEvidence(intent, lines)
	if err != nil {
		return factProvenanceUnverified, 0, "the recorded activity could not be read, so the evidence is unverified"
	}
	if !ok {
		return factProvenanceUnverified, 0, "evidence does not quote any line of this intent's recorded activity; quote the output verbatim instead of paraphrasing it"
	}
	if source == factSourceTargetResponse {
		return factProvenanceRecorded, id, ""
	}
	return factProvenanceUnverified, id, "the recorded activity does not establish the source of the quoted text"
}

// normalizeFactSource returns the stored source for a record_fact input: empty
// means inference, a value outside factSources is an error.
func normalizeFactSource(s string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(s))
	if norm == "" {
		return factSourceInference, nil
	}
	for _, v := range factSources {
		if norm == v {
			return v, nil
		}
	}
	return "", fmt.Errorf("source %q is not valid: use one of %s (omit it for inference)", s, strings.Join(factSources, ", "))
}

// recordOneFact writes one fact node and links it to the intent (intent→yields→fact).
// defaultIntent is the default intent for batch mode (used when this item gives no
// intent_id).
func (t *ToolSet) recordOneFact(it factItem, defaultIntent int64) (int64, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("summary must not be empty: every fact, including each batch item, requires its own one-sentence summary")
	}
	source, err := normalizeFactSource(it.Source)
	if err != nil {
		return 0, err
	}
	anchors, err := it.factAssetAnchors()
	if err != nil {
		return 0, err
	}
	intent := pid(it.IntentID)
	if intent <= 0 {
		intent = defaultIntent
	}
	if intent > 0 {
		node, err := t.ts.GetNode(intent)
		if err != nil || node == nil || node.Kind != db.KindIntent {
			return 0, fmt.Errorf("intent_id must be an intent of this task (related-task intents are read-only)")
		}
	}
	// Tie the claim to recorded work before storing it (#124 row 1). A fact the
	// server cannot corroborate loses the authority its declared source and
	// confidence imply: it is stored as inference/inferred and marked unverified,
	// so prove_goal refuses it even if the model labelled it observed.
	confidence := strings.TrimSpace(it.Confidence)
	prov, provActivity, provNote := t.factProvenance(source, it.Evidence, intent)
	if prov == factProvenanceUnverified {
		if source == factSourceTargetResponse || source == factSourceToolOutput || source == factSourceOperatorInput {
			source = factSourceInference
		}
		if strings.EqualFold(confidence, "observed") {
			confidence = "inferred"
		}
	}
	// A tool_output fact the server tied to a recorded tool_result of this intent
	// is an observation the server itself verified: factProvenance returns
	// factProvenanceRecorded for source=tool_output only when every evidence line
	// is in one tool_result and none was echoed from a tool input. When the caller
	// left the confidence empty, set it to observed so the fact can prove a goal:
	// prove_goal already accepts exactly this shape (source tool_output, provenance
	// recorded_activity), so the "observed" label is the only thing the model still
	// has to supply, and the item schema marks confidence optional. The source and
	// provenance checks keep inference, target_response, third_party_intel,
	// operator_input and unverified ties out; a confidence the caller set stays as
	// given.
	if confidence == "" && source == factSourceToolOutput && prov == factProvenanceRecorded {
		confidence = "observed"
	}
	payload := map[string]any{"summary": it.Summary, "source": source, "provenance": prov}
	if it.Outcome != "" && it.Outcome != "verified" && it.Outcome != "negative" && it.Outcome != "blocked" && it.Outcome != "incomplete" {
		return 0, fmt.Errorf("invalid fact outcome")
	}
	scope, err := normalizeFactObservationScope(it.ObservationScope)
	if err != nil {
		return 0, err
	}
	for key, value := range map[string]string{"outcome": it.Outcome, "checkpoint": it.Checkpoint, "revisit_condition": it.RevisitCondition, "test_dimension": it.TestDimension} {
		if strings.TrimSpace(value) != "" {
			payload[key] = value
		}
	}
	if scope != nil {
		payload["observation_scope"] = scope
	}
	if it.Detail != "" {
		payload["detail"] = it.Detail
	}
	if e := strings.TrimSpace(it.Evidence); e != "" {
		payload["evidence"] = e
	}
	if confidence != "" {
		payload["confidence"] = confidence
	}
	if provActivity > 0 {
		payload["provenance_activity_id"] = provActivity
	}
	if provNote != "" {
		payload["provenance_note"] = provNote
	}
	// a fact is its OWN node kind (distinct from a vuln finding).
	id, err := t.ts.AddNode(db.KindFact, payload, 5, "confirmed", t.worker, anchors)
	if err != nil {
		return 0, err
	}
	if intent > 0 {
		_ = t.ts.Link(intent, db.RelYields, id) // chain: intent -> fact
	}
	t.writes.Facts++
	return id, nil
}

// runningIntent is the intent this ToolSet works for (the worker's claimed
// intent, set by SetOwnerNode), or 0 when the owner node is not an intent
// (planner: the task root) or unknown.
func (t *ToolSet) runningIntent() int64 {
	if t.ts == nil || t.ownerNode <= 0 {
		return 0
	}
	node, err := t.ts.GetNode(t.ownerNode)
	if err != nil || node == nil || node.Kind != db.KindIntent {
		return 0
	}
	return node.ID
}

func (t *ToolSet) recordFact() actool.CoreTool {
	return t.writeExpToolRaw("record_fact", "Write an exploration [fact/conclusion] into the exploration graph, linked to the intent that produced it (intent_id). Used to record exploration results — both [positive conclusions] like fingerprinting/enumeration, and [negative conclusions] like 'port closed'/'parameter not injectable'/'no login entry found'.\n"+
		"⚠️Multiple observations from one exploration must be [consolidated into ONE fact], not split into many; whenever they can be merged into one fact, use one: summary = a one-sentence summary of this conclusion, detail = the related details (may contain multiple concrete items). Example: a fingerprinting intent → one fact {summary:'identified the tech stack and response characteristics of site X', detail:'nginx 1.25 / Vue3 / 200 / title=.. / body_len=..'}, rather than one fact each for status code, fingerprint, and title. One intent usually produces exactly one fact; splitting too finely bloats the graph endlessly.\n"+
		"★facts is the only parameter: facts:[{...}] with one item per [mutually distinct] conclusion, usually exactly one item. Returns an ids array, same length and order as facts. An item without intent_id is linked to the intent you are running.\n"+
		"⚠️Write only conclusions you [actually saw] in tool output — don't extrapolate. evidence and confidence keep inaccurate conclusions from polluting the graph:\n"+
		"  · evidence = [one line] of key evidence supporting this conclusion: the one or two most proving output lines, copied verbatim from one tool output, **keep it brief**; the command and other details belong in detail, and large output blocks do not belong here.\n"+
		"  · confidence = observed (seen directly in output) | inferred (inferred from phenomena).\n"+
		"  · source = where the content came from: target_response (content the target itself returned: page bodies, headers, error messages, banners, even when a tool fetched it) | tool_output (a tool's own result about the target: port states, scanner verdicts, status codes, timings) | third_party_intel (OSINT, CVE databases, public reports) | operator_input (given by the human operator) |       inference (your own reasoning; the default when omitted). Any other value is refused.\n"+
		"  · **evidence is checked against this intent's recorded activity**: every evidence line must appear verbatim in the one tool output it quotes (a line under 12 characters must be a whole output line), and text you wrote into a tool's input does not count. Shell and other free-text tool output can relay a target's words and cannot prove a goal by themselves. For operator_input, quote the operator's message to this intent.\n"+
		"  · **Negative conclusions** (not injectable / port closed / no entry found / 403 denied, etc.) state only \"observation + tentative reading\" — state what you actually saw, set outcome=\"negative\", and fill observation_scope ({host, path, method, actor, status_code, untested_dimensions}) so a single-actor or single-method failure is never misread as closing untested identities or methods; whether to abandon the direction is for the planner to decide globally; always provide evidence, mark inferred when the means weren't exhausted or the evidence is weak (including probed only once, looks-like), and mark observed only when truly exhausted and directly seen."+
		recordFactContractNote,
		recordFactSchema(),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			a, batch, err := decodeRecordFactInput(in)
			if err != nil {
				return actool.Errorf("invalid record_fact input: " + err.Error() + "; no facts were written"), nil
			}
			items := a.Facts
			if !batch {
				items = []factItem{a.factItem}
			}
			// Default intent of the items: a legacy top-level intent_id, else the
			// intent this worker is running (the published schema has no top level).
			defaultIntent := pid(a.factItem.IntentID)
			if defaultIntent <= 0 {
				defaultIntent = t.runningIntent()
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				if isRouteExhaustionClaim(it.Summary + " " + it.Detail) {
					claimTxt := it.Summary + " " + it.Detail + " " + it.Evidence
					if gerr := missingDiscoveryCoverageErrorForClaim(t.ts, claimTxt); gerr != nil {
						errs[strconv.Itoa(i)] = gerr.Error()
						continue
					}
				}
				id, err := t.recordOneFact(it, defaultIntent)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}

			if !batch { // single: keep the original return
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("fact recorded: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
				out["retry_instruction"] = "Retry only failed indices with complete facts, including summary. Successful indices were already saved; do not retry them."
			}
			result, err := jsonResult(out)
			result.IsError = len(errs) > 0
			return result, err
		})
}

type hintItem struct {
	Text        string            `json:"text"`
	AssetIDs    []json.RawMessage `json:"asset_ids"`
	TrafficRefs []db.TrafficRef   `json:"traffic_refs"`
}

// addOneHint attaches a hint node (active) to the exploration graph, optionally
// anchored to assets; returns the id. Its origin is t.worker, the agent that wrote
// it: "human" for the main-agent chat, "orchestrator" for cross-task orchestration.
func (t *ToolSet) addOneHint(it hintItem) (int64, error) {
	if len(it.TrafficRefs) > 0 && !findingTrafficBindingEnabled() {
		return 0, fmt.Errorf("automatic agent traffic binding is off; the hint carrying traffic_refs was not saved — enable it in system settings, or hand over text only")
	}
	if strings.TrimSpace(it.Text) == "" {
		return 0, fmt.Errorf("text must not be empty")
	}
	var anchors []int64
	for _, raw := range it.AssetIDs {
		if tid := pid(raw); tid > 0 {
			anchors = append(anchors, tid)
		}
	}
	refs, err := db.NormalizeTrafficRefs(it.TrafficRefs)
	if err != nil {
		return 0, err
	}
	payload := map[string]any{"text": it.Text}
	if len(refs) > 0 {
		payload["traffic_refs"] = refs
	}
	// Waking the planner is not done here per item — addHint fires it once after the
	// whole batch is written (carrying the hint texts), so one add_hint with multiple
	// hints doesn't spam the planner's trigger lines one by one.
	return t.ts.AddNode(db.KindHint, payload, 0, "active", t.worker, anchors)
}

type goalItem struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass"`
}

// addOneGoal attaches a goal node (open) to the exploration graph: linked to the
// task root (origin fact, rel spawns). origin comes from t.worker (default system):
// the goals decomposer's writes record "goals", the main agent's runtime writes
// record "human". Waking the planner is done once by setGoals after the whole batch
// (see below); this only persists.
func (t *ToolSet) addOneGoal(it goalItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text must not be empty")
	}
	payload := map[string]any{"text": text}
	if vc := strings.TrimSpace(it.VulnClass); vc != "" {
		payload["vulnclass"] = vc
	}
	origin := t.worker
	if origin == "" {
		origin = "system"
	}
	id, err := t.ts.AddNode(db.KindGoal, payload, 0, "open", origin, nil)
	if err != nil {
		return 0, err
	}
	if of, _ := t.ts.OriginFactID(); of > 0 && id > 0 {
		_ = t.ts.Link(of, db.RelSpawns, id) // goals descend from the task root (origin fact)
	}
	return id, nil
}

// setGoals adds exploration goals (goal nodes) to [this task]. It is both the goal
// decomposer's submission tool and the main agent's tool for adding goals at runtime
// — the same managed tool, with description/schema editable in the web UI and
// bindable per agent.
func (t *ToolSet) setGoals() actool.CoreTool {
	return writeTool("set_goals",
		"Add exploration goals (goals) to [this task]. A goal = a final deliverable/verifiable result, not an attack step or recon action.\n"+
			"★Batch preferred: put multiple goals in the goals array in a single submission; the returned ids match it in length and order (failed items get id=0, details in errors). For a single goal, omit goals and pass the top-level text.\n"+
			"vulnclass is optional: the corresponding vulnerability class (e.g. SQLi/IDOR); leave empty for business-logic goals. Whether a goal is met is judged and marked met by the system; this tool only adds.",
		obj(map[string]any{
			"task_id":   str("optional: target task id (required when called from a task-less chat agent such as Auto)"),
			"goals":     map[string]any{"type": "array", "description": "[Prefer this] array of goals to add, processed in order. Each element: text (required, an independently verifiable final goal) + vulnclass (optional). The returned ids match this array in length and order.", "items": map[string]any{"type": "object"}},
			"text":      str("[single] one independently verifiable final goal"),
			"vulnclass": str("[single] the corresponding vulnerability class (if clear), e.g. SQLi/IDOR; may be empty for business-logic goals"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_goals is not enabled: ExplorationStore is not initialized"), nil
			}
			var a struct {
				Goals    []goalItem `json:"goals"`
				goalItem            // single mode: top-level text/vulnclass
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Goals) > 0
			items := a.Goals
			if !batch {
				items = []goalItem{a.goalItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneGoal(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// Wake the planner (once for the whole batch). Prefer notifyGoal: one
				// set_goals records a single "human added N goals: …" trigger instead of
				// spamming one per item; the decomposer/worker don't have this callback →
				// fall back to plain notify (the decomposer's round-0 doesn't even have
				// notify wired, i.e. a no-op, because the planner hasn't started yet).
				switch {
				case t.notifyGoal != nil:
					t.notifyGoal(addedTexts)
				case t.notify != nil:
					t.notify()
				}
				// The main agent adds a goal at runtime → pull a completed/paused task back
				// to running (the terminal gate swallows plain notifies; an explicit revive
				// is required). Only mainagent has this callback wired; decomposer/worker are nil.
				if t.resumeTask != nil {
					t.resumeTask()
				}
			}

			if !batch { // single: keep the original return
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("goal added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

type constraintItem struct {
	Text string `json:"text"`
	Type string `json:"type"` // allow | deny
}

// addOneConstraint persists one operation constraint into task_constraints. origin
// comes from t.worker (default system): the decomposer writes "goals", the main
// agent writes "human".
func (t *ToolSet) addOneConstraint(it constraintItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text must not be empty")
	}
	kind := strings.TrimSpace(strings.ToLower(it.Type))
	if kind == "" {
		kind = "deny" // default to deny: more conservative when the type is unmarked
	}
	if kind != "allow" && kind != "deny" {
		return 0, fmt.Errorf("type must be allow or deny")
	}
	return t.ts.AddConstraint(kind, text, t.worker)
}

// setConstraints adds operation constraints to [this task] (allow = what's permitted
// / deny = what's forbidden). It is both the goal decomposer's round-0
// constraint-extraction submission tool and the main agent's tool for adding
// constraints at runtime — the same managed tool, with description/schema editable
// in the web UI and bindable per agent. Constraints are injected into the
// planner/worker system prompts to bound exploration.
func (t *ToolSet) setConstraints() actool.CoreTool {
	return writeTool("set_constraints",
		"Add operation constraints to [this task] to bound exploration: type=allow (operations permitted) or deny (operations forbidden).\n"+
			"A constraint = a rule about 'which operations may/may not be performed' (e.g. 'test only the current port, don't scan others' / 'no write operations on the production database' / 'passive reconnaissance only') — not a goal, not an attack step.\n"+
			"★Batch preferred: put multiple constraints in the constraints array in a single submission; the returned ids match it in length and order (failed items get id=0, details in errors). For a single constraint, omit constraints and pass the top-level text/type.\n"+
			"Register only constraints [explicitly stated] in the task goal/description — don't invent any; when unsure about the type, use deny (more conservative).",
		obj(map[string]any{
			"task_id":     str("optional: target task id (required when called from a task-less chat agent such as Auto)"),
			"constraints": map[string]any{"type": "array", "description": "[Prefer this] array of constraints to add, processed in order. Each element: text (required, one constraint) + type (allow|deny). The returned ids match this array in length and order.", "items": map[string]any{"type": "object"}},
			"text":        str("[single] the content of one operation constraint"),
			"type":        str("[single] allow or deny; defaults to deny when omitted"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_constraints is not enabled: ExplorationStore is not initialized"), nil
			}
			var a struct {
				Constraints    []constraintItem `json:"constraints"`
				constraintItem                  // single mode: top-level text/type
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Constraints) > 0
			items := a.Constraints
			if !batch {
				items = []constraintItem{a.constraintItem}
			}
			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.addOneConstraint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}
			if !batch { // single: keep the simple return
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("constraint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) addHint() actool.CoreTool {
	return t.writeExpTool("add_hint", "Attach a strategic hint to the exploration graph; the planner reads it the next time it generates intents. The hint is stored with the calling agent as its origin (human for the main-agent chat, orchestrator for cross-task orchestration, otherwise the agent's name).\n"+
		"★Batch preferred: put multiple hints in the hints array in a single submission (saves round trips vs. one call per item). Returns an ids array, same length and order as hints (failed items get id=0, details in errors). For a single hint, omit hints and pass the top-level text.",
		obj(map[string]any{
			"hints":        map[string]any{"type": "array", "description": "[Prefer this] array of hints to add, processed in order. Each element has the same fields as the top-level ones below (text/asset_ids/traffic_refs). The returned ids match this array in length and order.", "items": obj(map[string]any{"text": str("hint content"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": HintTrafficSchema()})},
			"text":         str("[single] hint content, e.g. 'focus on post-auth endpoints'"),
			"traffic_refs": HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "asset ids to anchor (optional, 0/1/many)"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Hints    []hintItem `json:"hints"`
				hintItem            // single mode: top-level text/asset_ids
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Hints) > 0
			items := a.Hints
			if !batch {
				items = []hintItem{a.hintItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneHint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// Wake the planner (once for the whole batch). Prefer notifyHint: one
				// add_hint records a single "<origin> added N strategic hints: …" trigger,
				// so the planner knows "this round was fired by a new hint", who wrote it,
				// and sees its content; when the callback isn't wired, fall back to plain
				// notify (bare wake; the hint is still folded into the graph for it to read).
				switch {
				case t.notifyHint != nil:
					t.notifyHint(t.worker, addedTexts)
				case t.notify != nil:
					t.notify()
				}
			}

			if !batch { // single: keep the original return
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("hint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}
