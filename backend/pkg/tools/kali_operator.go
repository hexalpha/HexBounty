package tools

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
)

// Separate credential and RPC path are not reachable through model-facing tools.
func CallKaliOperator(ctx context.Context, args map[string]any) (json.RawMessage, error) {
	client, err := newKaliClientToken(os.Getenv("HEXB_OPERATOR_MCP_TOKEN_FILE"))
	if err != nil {
		return nil, err
	}
	defer client.http.CloseIdleConnections()
	client.url = strings.TrimSuffix(client.url, "/mcp") + "/operator/mcp"
	reply, err := client.rpc(ctx, "operator-request", "tools/call", map[string]any{"name": "operator_terminal", "arguments": args}, 524288)
	if err != nil {
		return nil, err
	}
	if reply.Result.IsError || len(reply.Result.Content) != 1 || !json.Valid([]byte(reply.Result.Content[0].Text)) {
		return nil, errors.New("invalid operator terminal response")
	}
	return json.RawMessage(reply.Result.Content[0].Text), nil
}

// Read-only capability discovery uses the normal credential and a fixed MCP name.
func DiscoverKaliCapabilities(ctx context.Context, args map[string]any) (json.RawMessage, error) {
	client, err := newKaliClient()
	if err != nil {
		return nil, err
	}
	defer client.http.CloseIdleConnections()
	reply, err := client.rpc(ctx, "inventory-request", "tools/call", map[string]any{"name": "capabilities_discover", "arguments": args}, 524288)
	if err != nil {
		return nil, err
	}
	if reply.Result.IsError || len(reply.Result.Content) != 1 || !json.Valid([]byte(reply.Result.Content[0].Text)) {
		return nil, errors.New("invalid capability inventory")
	}
	return json.RawMessage(reply.Result.Content[0].Text), nil
}
