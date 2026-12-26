package agents

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

type object = map[string]any

// Preserve JSON numbers exactly. Standard map decoding silently overwrites
// duplicate keys, so reject ambiguous inputs before editing a user's file.
func readValue(d *json.Decoder, depth int) (any, error) {
	if depth > 128 {
		return nil, errors.New("excessive JSON nesting")
	}
	token, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch token {
	case json.Delim('{'):
		value := object{}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return nil, err
			}
			k, ok := key.(string)
			if !ok {
				return nil, errors.New("invalid JSON key")
			}
			if _, exists := value[k]; exists {
				return nil, errors.New("duplicate JSON key")
			}
			value[k], err = readValue(d, depth+1)
			if err != nil {
				return nil, err
			}
		}
		_, err := d.Token()
		return value, err
	case json.Delim('['):
		values := []any{}
		for d.More() {
			value, err := readValue(d, depth+1)
			if err != nil {
				return nil, err
			}
			values = append(values, value)
		}
		_, err := d.Token()
		return values, err
	default:
		return token, nil
	}
}

func readObject(data []byte) (object, error) {
	if data == nil {
		return object{}, nil
	}
	if !utf8.Valid(data) {
		return nil, errors.New("invalid UTF-8 in config")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	value, err := readValue(dec, 0)
	if err != nil {
		return nil, err
	}
	obj, ok := value.(object)
	if !ok {
		return nil, errors.New("expected a JSON object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing JSON data")
	}
	return obj, nil
}

type detected struct {
	mode    string
	count   int
	invalid bool
}

// A handler is owned only when its entire command and type match. Never
// remove a group containing other handlers or rewrite a user's custom command.
func (s spec) strip(groups object, event string, flat, legacy bool, state *detected) error {
	value, exists := groups[event]
	if !exists {
		return nil
	}
	items, ok := value.([]any)
	if !ok {
		return fmt.Errorf("expected an array for %s", event)
	}
	out := make([]any, 0, len(items))
	for _, item := range items {
		group, ok := item.(object)
		if !ok {
			return fmt.Errorf("expected an object in %s", event)
		}
		entries := []any{group}
		if !flat {
			nested, exists := group["hooks"]
			if !exists {
				out = append(out, item)
				continue
			}
			entries, ok = nested.([]any)
			if !ok {
				return fmt.Errorf("expected nested hooks array in %s", event)
			}
		}
		keep := make([]any, 0, len(entries))
		for _, v := range entries {
			handler, ok := v.(object)
			if !ok {
				return fmt.Errorf("expected a hook object in %s", event)
			}
			mode := s.mode(handler["command"])
			if mode == "" {
				keep = append(keep, v)
				continue
			}
			if flat {
				if len(handler) != 2 || handler["failClosed"] != (mode == "enforce") {
					return errors.New("customized Cursor hook, review manually")
				}
			} else if handler["type"] != "command" || len(handler) != 2 {
				return errors.New("customized fencectl hook, review manually")
			}
			state.count++
			state.mode = mode
			if legacy || (!flat && group["matcher"] != s.matcher) || state.count > 1 {
				state.invalid = true
			}
		}
		if len(keep) == len(entries) {
			out = append(out, item)
			continue
		}
		if len(keep) > 0 {
			group["hooks"] = keep
			out = append(out, group)
		} else if !flat && len(group) > 2 {
			return errors.New("customized matcher group, review manually")
		}
	}
	if len(out) == 0 {
		delete(groups, event)
	} else {
		groups[event] = out
	}
	return nil
}

func (s spec) modifyJSON(data []byte, remove, shadow bool) ([]byte, detected, error) {
	var state detected
	root, err := readObject(data)
	if err != nil {
		return nil, state, err
	}
	// Earlier releases wrote BeforeTool for these three clients.
	if s.id == "codex" || s.id == "antigravity" || s.id == "cursor" {
		if old, ok := root["hooks"].(object); ok {
			if err := s.strip(old, "BeforeTool", false, true, &state); err != nil {
				return nil, state, err
			}
			if len(old) == 0 {
				delete(root, "hooks")
			}
		}
	}
	key := "hooks"
	if s.id == "antigravity" {
		key = "fencectl"
	}
	raw, exists := root[key]
	groups, ok := raw.(object)
	if exists && !ok {
		return nil, state, fmt.Errorf("%s must be an object", key)
	}
	if !exists {
		groups = object{}
	}
	flat := s.id == "cursor"
	if flat {
		if version, ok := root["version"]; ok && version != json.Number("1") {
			return nil, state, errors.New("unsupported Cursor hooks version")
		}
		if _, ok := root["version"]; !ok {
			state.invalid = true
		}
	}
	if err := s.strip(groups, s.event, flat, false, &state); err != nil {
		return nil, state, err
	}
	if s.id == "antigravity" && exists {
		if groups["enabled"] == false {
			state.invalid = true
		}
		if !remove && (state.count == 0 || groups["enabled"] == false) {
			return nil, state, errors.New("existing or disabled Antigravity group named fencectl, review manually")
		}
	}
	if root["disableAllHooks"] == true {
		state.invalid = true
	}
	if remove {
		if state.count == 0 {
			return data, state, nil
		}
		if len(groups) == 0 {
			delete(root, key)
		}
	} else {
		command := s.command(shadow)
		entry := object{"matcher": s.matcher, "hooks": []any{object{"type": "command", "command": command}}}
		if flat {
			root["version"] = 1
			entry = object{"command": command, "failClosed": !shadow}
		}
		list, _ := groups[s.event].([]any)
		groups[s.event] = append(list, entry)
		root[key] = groups
	}
	b, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, state, err
	}
	return append(b, '\n'), state, nil
}
