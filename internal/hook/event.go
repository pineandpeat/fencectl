package hook

import (
	"errors"
	"strings"

	"github.com/pineandpeat/fencectl/internal/strictjson"
)

// Parse the supported wire spellings once. Unknown metadata is harmless,
// but selecting one of two different tool or argument fields is ambiguous.
type toolEvent struct {
	name    string
	args    map[string]any
	session string
}

func textField(obj map[string]any, key string) string {
	s, _ := obj[key].(string)
	return strings.TrimSpace(s)
}

func decodeEvent(raw []byte, host string) (toolEvent, error) {
	var event toolEvent
	doc, err := strictjson.Decode(raw)
	if err != nil {
		return event, errors.New("invalid or ambiguous JSON event")
	}
	for k, v := range doc {
		switch strings.ToLower(k) {
		case "tool_name", "tool", "toolname":
			if (k != "tool_name" && k != "tool" && k != "toolName") || event.name != "" || textField(doc, k) == "" {
				return event, errors.New("missing or ambiguous tool name")
			}
			event.name = textField(doc, k)
		case "tool_input", "arguments", "input":
			args, ok := v.(map[string]any)
			if (k != "tool_input" && k != "arguments" && k != "input") || !ok || event.args != nil {
				return event, errors.New("invalid or ambiguous tool arguments")
			}
			event.args = args
		case "session_id":
			if _, ok := v.(string); k != "session_id" || (!ok && v != nil) {
				return event, errors.New("invalid session field")
			}
			event.session = textField(doc, k)
		}
	}
	if _, present := doc["command"]; present {
		if event.args != nil || textField(doc, "command") == "" {
			return event, errors.New("invalid or ambiguous command")
		}
		if event.name == "" {
			event.name = "bash"
		}
		event.args = map[string]any{"command": doc["command"]}
	}
	if host == "antigravity" {
		if call, ok := doc["toolCall"].(map[string]any); ok {
			if event.args != nil || event.name != "" {
				return event, errors.New("ambiguous tool call")
			}
			event.name = textField(call, "name")
			args, ok := call["args"].(map[string]any)
			if !ok {
				return event, errors.New("invalid tool call arguments")
			}
			event.args = args
			event.session = textField(doc, "conversationId")
		} else if _, present := doc["toolCall"]; present {
			return event, errors.New("invalid tool call")
		}
	}
	if host == "cursor" && event.session == "" {
		event.session = textField(doc, "conversation_id")
	}
	if event.name == "" || event.name == "unknown" {
		return event, errors.New("missing tool name")
	}
	if event.args == nil {
		event.args = map[string]any{}
	}
	if key := requiredField(host, event.name); key != "" && textField(event.args, key) == "" {
		return event, errors.New("missing required tool argument")
	}
	return event, nil
}

func requiredField(host, tool string) string {
	switch host {
	case "claude":
		switch strings.ToLower(tool) {
		case "read", "write", "edit", "multiedit":
			return "file_path"
		case "webfetch":
			return "url"
		}
	case "pi":
		switch strings.ToLower(tool) {
		case "read", "write", "edit":
			return "path"
		}
	}
	return ""
}
