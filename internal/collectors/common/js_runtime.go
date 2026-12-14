package common

import (
	"bytes"
	"encoding/json"
	"strings"
)

func IsJSRuntime(name string) bool {
	return name == "node" || name == "deno" || name == "bun"
}

// JSRuntimeRequest is the object accepted by npm and pnpm devEngines.runtime.
type JSRuntimeRequest struct {
	Name    string
	Version string
	OnFail  string
}

// JSRuntimeRequests preserves array offsets, including unsupported tool names.
func JSRuntimeRequests(data json.RawMessage) ([]JSRuntimeRequest, bool, error) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || string(data) == "null" {
		return nil, false, nil
	}
	if data[0] == '[' {
		var requests []JSRuntimeRequest
		err := json.Unmarshal(data, &requests)
		return requests, true, err
	}
	var request JSRuntimeRequest
	err := json.Unmarshal(data, &request)
	return []JSRuntimeRequest{request}, false, err
}

func StaticJSVersion(value string) bool {
	return value != "" && !strings.ContainsAny(value, "${}\u0000\r\n")
}
