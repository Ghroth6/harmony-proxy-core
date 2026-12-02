//go:build with_gvisor

package vpntun

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"github.com/metacubex/mihomo/mobile/jsonvalue"
)

// The v1 export also accepts the original cursor protocol. Both forms read the same
// bounded engine window; the application computes its UI cursor from the range total.
type ProviderResourceCommand struct {
	ProviderResourceRequest
	Cursor *int `json:"cursor,omitempty"`
	Offset *int `json:"offset,omitempty"`
	Limit  *int `json:"limit,omitempty"`
}

func DecodeProviderResourceRequest(input []byte) (ProviderResourceCommand, error) {
	var command ProviderResourceCommand
	if err := jsonvalue.Validate(input); err != nil {
		return command, err
	}
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&command); err != nil {
		return command, err
	}
	if decoder.Decode(new(any)) != io.EOF || (command.Category != "proxy" && command.Category != "rule") {
		return command, errors.New("invalid provider request")
	}
	if command.Offset != nil || command.Limit != nil {
		if command.Cursor != nil || command.Action != "list" || command.Offset == nil || command.Limit == nil ||
			*command.Offset < 0 || *command.Limit < 1 || *command.Limit > MaxProviderRows {
			return command, errors.New("invalid provider window")
		}
		command.Window = ProviderWindow{Offset: *command.Offset, Limit: *command.Limit}
	} else if command.Cursor != nil {
		command.Window.Offset = *command.Cursor
	}
	return command, nil
}

type ProviderWireReceipt struct {
	RequestID string `json:"requestId"`
	ProviderResourceReceipt
	Count      *int `json:"total,omitempty"`
	NextCursor int  `json:"nextCursor,omitempty"`
}

func (command ProviderResourceCommand) Receipt(id string, result ProviderResourceReceipt) ProviderWireReceipt {
	reply := ProviderWireReceipt{RequestID: id, ProviderResourceReceipt: result}
	if command.Action != "list" || result.Code != "" {
		return reply
	}
	if command.Limit != nil {
		reply.Count = &result.Total
	} else if len(result.Items) < result.Total-command.Window.Offset {
		reply.NextCursor = command.Window.Offset + len(result.Items)
	}
	return reply
}
