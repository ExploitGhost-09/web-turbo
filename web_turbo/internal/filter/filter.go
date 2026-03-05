// File: internal/filter/filter.go
package filter

import (
	"fmt"
	"strconv"
	"strings"
)

type statusRange struct {
	min int
	max int
}

type Config struct {
	match          []statusRange
	filter         []statusRange
	whitelist      []statusRange
	blacklistPaths []string
}

func NewConfig(mc, fc, whitelist, blacklist string) (*Config, error) {
	cfg := &Config{}

	var err error
	if mc != "" {
		cfg.match, err = parseRanges(mc)
		if err != nil {
			return nil, fmt.Errorf("parse match codes: %w", err)
		}
	}
	if fc != "" {
		cfg.filter, err = parseRanges(fc)
		if err != nil {
			return nil, fmt.Errorf("parse filter codes: %w", err)
		}
	}
	if whitelist != "" {
		cfg.whitelist, err = parseRanges(whitelist)
		if err != nil {
			return nil, fmt.Errorf("parse whitelist codes: %w", err)
		}
	}
	if blacklist != "" {
		for _, p := range strings.Split(blacklist, ",") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			cfg.blacklistPaths = append(cfg.blacklistPaths, p)
		}
	}

	return cfg, nil
}

func parseRanges(expr string) ([]statusRange, error) {
	var ranges []statusRange
	for _, token := range strings.Split(expr, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if strings.Contains(token, "-") {
			parts := strings.SplitN(token, "-", 2)
			if len(parts) != 2 {
				return nil, fmt.Errorf("invalid range: %q", token)
			}
			min, err := strconv.Atoi(strings.TrimSpace(parts[0]))
			if err != nil {
				return nil, fmt.Errorf("invalid code %q: %w", parts[0], err)
			}
			max, err := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err != nil {
				return nil, fmt.Errorf("invalid code %q: %w", parts[1], err)
			}
			if min > max {
				min, max = max, min
			}
			ranges = append(ranges, statusRange{min: min, max: max})
		} else {
			code, err := strconv.Atoi(token)
			if err != nil {
				return nil, fmt.Errorf("invalid code %q: %w", token, err)
			}
			ranges = append(ranges, statusRange{min: code, max: code})
		}
	}
	return ranges, nil
}

func inRanges(code int, ranges []statusRange) bool {
	for _, r := range ranges {
		if code >= r.min && code <= r.max {
			return true
		}
	}
	return false
}

func (c *Config) ShouldReport(path string, status int) bool {
	for _, b := range c.blacklistPaths {
		if strings.Contains(path, b) {
			return false
		}
	}

	if len(c.whitelist) > 0 && !inRanges(status, c.whitelist) {
		return false
	}

	if len(c.match) > 0 && !inRanges(status, c.match) {
		return false
	}

	if len(c.filter) > 0 && inRanges(status, c.filter) {
		return false
	}

	return true
}
