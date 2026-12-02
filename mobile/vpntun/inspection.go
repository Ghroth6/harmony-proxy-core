//go:build with_gvisor

package vpntun

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gofrs/uuid/v5"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/mobile/jsonvalue"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

const inspectionPageSize = 32

type InspectionRequest struct {
	RunIdentity
	Action string `json:"action"`
	Query  string `json:"query"`
	Cursor string `json:"cursor"`
	ID     string `json:"id"`
}

type InspectionConnection struct {
	ID          string   `json:"id"`
	Target      string   `json:"target"`
	Network     string   `json:"network"`
	Upload      int64    `json:"upload"`
	Download    int64    `json:"download"`
	Rule        string   `json:"rule"`
	RulePayload string   `json:"rulePayload"`
	Chain       []string `json:"chain"`
}

type InspectionRule struct {
	Index   int    `json:"index"`
	Type    string `json:"type"`
	Payload string `json:"payload"`
	Proxy   string `json:"proxy"`
}

type InspectionReply struct {
	RequestID       string                 `json:"requestId"`
	Generation      uint64                 `json:"generation"`
	ProfileRevision uint64                 `json:"profileRevision"`
	Code            string                 `json:"code"`
	Next            string                 `json:"next"`
	Connections     []InspectionConnection `json:"connections"`
	Rules           []InspectionRule       `json:"rules"`
}

func DecodeInspectionRequest(raw []byte) (InspectionRequest, error) {
	var req InspectionRequest
	if err := jsonvalue.Validate(raw); err != nil {
		return req, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return req, err
	}
	if !req.valid() {
		return req, errors.New("invalid inspection request")
	}
	return req, nil
}

func inspectionID(value string) bool {
	if len(value) != 36 {
		return false
	}
	parsed, err := uuid.FromString(value)
	return err == nil && strings.EqualFold(value, parsed.String())
}

func (req InspectionRequest) valid() bool {
	if req.Generation == 0 || req.ProfileRevision == 0 || req.ConfigurationID == "" || len(req.ConfigurationID) > 1024 ||
		len(req.Query) > 256 || !utf8.ValidString(req.Query) {
		return false
	}
	switch req.Action {
	case "close":
		return inspectionID(req.ID) && req.Query == "" && req.Cursor == ""
	case "connections":
		return req.ID == "" && (req.Cursor == "" || inspectionID(req.Cursor))
	case "rules":
		start, err := strconv.Atoi(req.Cursor)
		return req.ID == "" && (req.Cursor == "" || err == nil && start >= 0 && strconv.Itoa(start) == req.Cursor)
	default:
		return false
	}
}

// Go owns the live tracker and routing graph. No HTTP controller or listening
// socket is needed. Closing the selected tracker under the graph lock prevents
// a concurrent reload from adopting a surviving flow before its closure.
func (e *Engine) InspectRun(req InspectionRequest) InspectionReply {
	out := InspectionReply{Generation: req.Generation, ProfileRevision: req.ProfileRevision, Connections: []InspectionConnection{}, Rules: []InspectionRule{}}
	if !req.valid() {
		out.Code = "INSPECTION_ARGUMENTS"
		return out
	}
	e.mu.Lock()
	if !e.currentRun(req.RunIdentity) {
		e.mu.Unlock()
		out.Code = "INSPECTION_RUN_CHANGED"
		return out
	}
	if req.Action == "close" {
		tracker := statistic.DefaultManager.Get(strings.ToLower(req.ID))
		if tracker == nil {
			out.Code = "INSPECTION_NOT_FOUND"
		} else if err := tracker.Close(); err != nil {
			out.Code = "INSPECTION_CLOSE_FAILED"
		}
		e.mu.Unlock()
	} else {
		// The slice returned by Rules refers to the graph captured under the
		// lock. Reads and searches do not hold the engine lock during traversal.
		rules := tunnel.Rules()
		e.mu.Unlock()
		if req.Action == "rules" {
			out.readRules(rules, req)
		} else {
			out.readConnections(req)
		}
		out.fitPage()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.currentRun(req.RunIdentity) {
		out.Code, out.Next = "INSPECTION_RUN_CHANGED", ""
		out.Connections, out.Rules = []InspectionConnection{}, []InspectionRule{}
	}
	return out
}

func inspectionMatches(query string, values ...string) bool {
	if query == "" {
		return true
	}
	for _, s := range values {
		if strings.Contains(strings.ToLower(s), query) {
			return true
		}
	}
	return false
}

// Keep C ABI and RPC replies within the same one-MiB frame while preserving
// the full target, matched rule and chain of every returned connection.
func inspectionPageLength[T any](rows []T) int {
	remaining := 1024*1024 - 1024 // envelope, request identity and delimiters
	for i, row := range rows {
		encoded, err := json.Marshal(row)
		if err != nil || len(encoded)+1 > remaining {
			return i
		}
		remaining -= len(encoded) + 1
	}
	return len(rows)
}

func (out *InspectionReply) fitPage() {
	if count := inspectionPageLength(out.Connections); count < len(out.Connections) {
		out.Connections = out.Connections[:count]
		if count == 0 {
			out.Code, out.Next = "INSPECTION_REPLY_INVALID", ""
			return
		}
		out.Next = out.Connections[count-1].ID
	}
	if count := inspectionPageLength(out.Rules); count < len(out.Rules) {
		index := out.Rules[count].Index
		out.Rules = out.Rules[:count]
		if count == 0 {
			out.Code, out.Next = "INSPECTION_REPLY_INVALID", ""
			return
		}
		out.Next = strconv.Itoa(index)
	}
}

func (out *InspectionReply) readRules(rules []C.Rule, req InspectionRequest) {
	start, _ := strconv.Atoi(req.Cursor)
	query := strings.ToLower(strings.TrimSpace(req.Query))
	for index := start; index < len(rules); index++ {
		rule := rules[index]
		if wrapper, ok := rule.(C.RuleWrapper); ok && wrapper.IsDisabled() {
			continue
		}
		kind, payload, target := rule.RuleType().String(), rule.Payload(), rule.Adapter()
		if !inspectionMatches(query, kind, payload, target) {
			continue
		}
		if len(out.Rules) == inspectionPageSize {
			out.Next = strconv.Itoa(index)
			return
		}
		out.Rules = append(out.Rules, InspectionRule{Index: index, Type: kind, Payload: payload, Proxy: target})
	}
}

func displayByteCounter(value int64) int64 {
	const maxSafe = 1<<53 - 1
	if value < 0 {
		return 0
	}
	if value > maxSafe {
		return maxSafe
	}
	return value
}

func (out *InspectionReply) readConnections(req InspectionRequest) {
	query, after := strings.ToLower(strings.TrimSpace(req.Query)), strings.ToLower(req.Cursor)
	// Manager.Range has no stable order. Keep only the first page plus one ID
	// after the cursor, even for a busy tracker. Concurrently closed rows are
	// naturally absent from the next refresh.
	rows := make([]InspectionConnection, 0, inspectionPageSize+1)
	statistic.DefaultManager.Range(func(t statistic.Tracker) bool {
		id := t.ID()
		if id <= after || len(rows) > inspectionPageSize && id >= rows[inspectionPageSize].ID {
			return true
		}
		info := t.Info()
		if info == nil || info.Metadata == nil {
			return true
		}
		target, network := info.Metadata.RemoteAddress(), strings.ToLower(info.Metadata.NetWork.String())
		if !inspectionMatches(query, target, network, info.Rule, info.RulePayload) && !inspectionMatches(query, info.Chain...) {
			return true
		}
		chain := append([]string{}, info.Chain...)
		row := InspectionConnection{ID: id, Target: target, Network: network, Rule: info.Rule, RulePayload: info.RulePayload, Chain: chain,
			Upload: displayByteCounter(info.UploadTotal.Load()), Download: displayByteCounter(info.DownloadTotal.Load())}
		index := sort.Search(len(rows), func(i int) bool { return rows[i].ID >= id })
		if len(rows) < inspectionPageSize+1 {
			rows = append(rows, InspectionConnection{})
		}
		copy(rows[index+1:], rows[index:])
		rows[index] = row
		return true
	})
	if len(rows) > inspectionPageSize {
		rows = rows[:inspectionPageSize]
		out.Next = rows[len(rows)-1].ID
	}
	out.Connections = rows
}
