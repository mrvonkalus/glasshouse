package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type request struct {
	Documents []string `json:"documents"`
}

func failure(code string) map[string]interface{} {
	return map[string]interface{}{"kind": "error", "code": code}
}

func number(kind, value string) map[string]interface{} {
	return map[string]interface{}{"kind": kind, "value": value}
}

func normalize(value interface{}) map[string]interface{} {
	switch v := value.(type) {
	case nil:
		return map[string]interface{}{"kind": "null"}
	case bool:
		return map[string]interface{}{"kind": "boolean", "value": v}
	case string:
		return number("string", v)
	case int:
		return number("integer", strconv.Itoa(v))
	case int64:
		return number("integer", strconv.FormatInt(v, 10))
	case uint64:
		return number("integer", strconv.FormatUint(v, 10))
	case float64:
		if math.IsNaN(v) {
			return number("float", ".nan")
		}
		if math.IsInf(v, 1) {
			return number("float", ".inf")
		}
		if math.IsInf(v, -1) {
			return number("float", "-.inf")
		}
		text := strconv.FormatFloat(v, 'g', -1, 64)
		if math.Trunc(v) == v {
			text += ".0"
		}
		return number("float", text)
	case []interface{}:
		items := make([]interface{}, len(v))
		for i, item := range v {
			items[i] = normalize(item)
		}
		return map[string]interface{}{"kind": "sequence", "items": items}
	case map[string]interface{}:
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		entries := make([]interface{}, 0, len(keys))
		for _, key := range keys {
			entries = append(entries, []interface{}{key, normalize(v[key])})
		}
		return map[string]interface{}{"kind": "mapping", "entries": entries}
	case map[interface{}]interface{}:
		keys := make([]string, 0, len(v))
		for key := range v {
			text, ok := key.(string)
			if !ok {
				return failure("unsupported-key")
			}
			keys = append(keys, text)
		}
		sort.Strings(keys)
		entries := make([]interface{}, 0, len(keys))
		for _, key := range keys {
			entries = append(entries, []interface{}{key, normalize(v[key])})
		}
		return map[string]interface{}{"kind": "mapping", "entries": entries}
	default:
		return failure("unsupported-value")
	}
}

func main() {
	var req request
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	results := make([]interface{}, 0, len(req.Documents))
	for _, doc := range req.Documents {
		var value interface{}
		if err := yaml.Unmarshal([]byte(doc), &value); err != nil {
			results = append(results, map[string]interface{}{"node": failure("parse-error"), "error": strings.SplitN(err.Error(), "\n", 2)[0]})
		} else {
			results = append(results, map[string]interface{}{"node": normalize(value), "error": nil})
		}
	}
	response := map[string]interface{}{"goVersion": runtime.Version(), "results": results}
	if err := json.NewEncoder(os.Stdout).Encode(response); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
