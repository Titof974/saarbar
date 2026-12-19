package models

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/anthropics/anthropic-sdk-go"

	"github.com/canarytech-io/saarbar/internal/fetch"
	"github.com/canarytech-io/saarbar/internal/llm"
	"github.com/canarytech-io/saarbar/internal/store"
)

// maxModels bounds how many models a provider's listing is read for: OpenRouter lists a
// few hundred, and a menu longer than this is no help.
const maxModels = 500

// listingTimeout bounds how long a provider may take to list its models.
const listingTimeout = 20 * time.Second

// Catalog asks a provider which models it serves, which is how the settings page tests it
// and fills a task's menu.  The provider's key is used and never answered.
func (r *Registry) Catalog(ctx context.Context, id int64) ([]string, error) {
	p, err := r.Store.ModelProvider(id)
	if err != nil {
		return nil, err
	}
	key, err := r.key(p)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, listingTimeout)
	defer cancel()
	var names []string
	switch p.Kind {
	case KindAnthropic:
		names, err = anthropicModels(ctx, p, key)
	case KindOllama:
		names, err = listing(ctx, strings.TrimRight(p.URL, "/")+"/api/tags", "", func(raw []byte) ([]string, error) {
			var answer struct {
				Models []struct {
					Name string `json:"name"`
				} `json:"models"`
			}
			err := json.Unmarshal(raw, &answer)
			var out []string
			for _, m := range answer.Models {
				out = append(out, m.Name)
			}
			return out, err
		})
	default:
		names, err = listing(ctx, strings.TrimRight(p.URL, "/")+"/models", key, func(raw []byte) ([]string, error) {
			var answer struct {
				Data []struct {
					ID string `json:"id"`
				} `json:"data"`
			}
			err := json.Unmarshal(raw, &answer)
			var out []string
			for _, m := range answer.Data {
				out = append(out, m.ID)
			}
			return out, err
		})
	}
	if err != nil {
		return nil, fmt.Errorf("%s did not list its models: %w", p.Name, err)
	}
	slices.Sort(names)
	names = slices.Compact(names)
	if len(names) > maxModels {
		names = names[:maxModels]
	}
	return names, nil
}

// listing reads a list of models from an address and parses it.
func listing(ctx context.Context, address, key string, parse func([]byte) ([]string, error)) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	res, err := fetch.ServiceClient(listingTimeout).Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		// The body may echo what was sent; only the status is told.
		return nil, statusError{status: res.Status, code: res.StatusCode}
	}
	names, err := parse(raw)
	if err != nil {
		return nil, fmt.Errorf("its answer is not a list of models: %w", err)
	}
	return names, nil
}

// statusError is a listing refused with a status other than 200.
type statusError struct {
	status string
	code   int
}

func (e statusError) Error() string { return "it answered " + e.status }

// anthropicModels lists the models of the Anthropic API, through its SDK.
func anthropicModels(ctx context.Context, p store.ModelProvider, key string) ([]string, error) {
	client := anthropic.NewClient(llm.ClaudeOptions(key, p.URL)...)
	pager := client.Models.ListAutoPaging(ctx, anthropic.ModelListParams{})
	var out []string
	for pager.Next() && len(out) < maxModels {
		out = append(out, pager.Current().ID)
	}
	if err := pager.Err(); err != nil {
		var apiErr *anthropic.Error
		if errors.As(err, &apiErr) {
			return nil, fmt.Errorf("the Anthropic API answered %d", apiErr.StatusCode)
		}
		return nil, err
	}
	return out, nil
}
