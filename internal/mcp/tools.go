package mcp

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/canarytech-io/saarbar/internal/httpapi"
)

// Tools lists the tools and their parameters as a client is told them, by asking a server
// that calls no one.  The API page shows them, so that it says what this binary serves.
// The tools are fixed in the code and the session is in memory, so a failure is a bug,
// which the tests meet first: it panics, as reading the embedded assets does.
func Tools() []httpapi.MCPTool {
	tools, err := listTools(context.Background())
	if err != nil {
		panic(err)
	}
	return tools
}

func listTools(ctx context.Context) ([]httpapi.MCPTool, error) {
	st, ct := sdk.NewInMemoryTransports()
	server, err := NewServer(&Client{}).Connect(ctx, st, nil)
	if err != nil {
		return nil, fmt.Errorf("mcp: listing the tools: %w", err)
	}
	defer server.Close()
	session, err := sdk.NewClient(&sdk.Implementation{Name: "saarbar"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("mcp: listing the tools: %w", err)
	}
	defer session.Close()
	listed, err := session.ListTools(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("mcp: listing the tools: %w", err)
	}
	tools := make([]httpapi.MCPTool, 0, len(listed.Tools))
	for _, t := range listed.Tools {
		tool := httpapi.MCPTool{Name: t.Name, Description: t.Description,
			ReadOnly: t.Annotations != nil && t.Annotations.ReadOnlyHint}
		// The schema reaches a client as JSON, and is read back as one.
		raw, err := json.Marshal(t.InputSchema)
		if err != nil {
			return nil, fmt.Errorf("mcp: the schema of %s: %w", t.Name, err)
		}
		var schema struct {
			Properties map[string]struct {
				Description string `json:"description"`
			} `json:"properties"`
			Required []string `json:"required"`
		}
		if err := json.Unmarshal(raw, &schema); err != nil {
			return nil, fmt.Errorf("mcp: the schema of %s: %w", t.Name, err)
		}
		for name, p := range schema.Properties {
			tool.Params = append(tool.Params, httpapi.MCPParam{Name: name, Description: p.Description,
				Required: slices.Contains(schema.Required, name)})
		}
		// A schema's properties have no order, so the required come first, then by name.
		slices.SortFunc(tool.Params, func(a, b httpapi.MCPParam) int {
			if a.Required != b.Required {
				if a.Required {
					return -1
				}
				return 1
			}
			return cmp.Compare(a.Name, b.Name)
		})
		tools = append(tools, tool)
	}
	slices.SortFunc(tools, func(a, b httpapi.MCPTool) int { return cmp.Compare(a.Name, b.Name) })
	return tools, nil
}
