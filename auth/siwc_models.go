package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
)

func (c *SIWCClient) Models(ctx context.Context, accessToken string) ([]string, error) {
	if accessToken == "" {
		return nil, errors.New("missing SIWC access token")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, SIWCResource+"/models", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, errors.New("SIWC model catalog request failed")
	}
	defer resp.Body.Close()
	body, err := readSIWCResponse(resp, 8<<20)
	if err != nil || len(body) > 8<<20 {
		return nil, errors.New("invalid SIWC model catalog size")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &SIWCUpstreamError{Status: resp.StatusCode, Code: "model_catalog_unavailable", RequestID: resp.Header.Get("X-Request-Id")}
	}
	var result struct {
		Models []json.RawMessage `json:"models"`
		Data   []json.RawMessage `json:"data"`
	}
	if json.Unmarshal(body, &result) != nil {
		return nil, errors.New("invalid SIWC model catalog")
	}
	entries := result.Models
	if entries == nil {
		entries = result.Data
	}
	if entries == nil {
		return nil, errors.New("SIWC model catalog missing models")
	}
	ids := make(map[string]bool)
	for _, raw := range entries {
		var id string
		if json.Unmarshal(raw, &id) != nil {
			var model struct {
				ID   string `json:"id"`
				Slug string `json:"slug"`
			}
			if json.Unmarshal(raw, &model) != nil {
				continue
			}
			id = model.ID
			if id == "" {
				id = model.Slug
			}
		}
		id = strings.TrimSpace(id)
		if id != "" && len(id) <= 128 && !strings.ContainsAny(id, "\r\n\t ") {
			ids[id] = true
		}
	}
	models := make([]string, 0, len(ids))
	for id := range ids {
		models = append(models, id)
	}
	sort.Strings(models)
	return models, nil
}
