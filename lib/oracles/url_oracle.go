package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
)

type Result struct {
	Status string     `json:"status"`
	AST    *AST       `json:"ast,omitempty"`
	Error  string     `json:"error,omitempty"`
}

type AST struct {
	Scheme   *string `json:"scheme"`
	Userinfo *string `json:"userinfo"`
	Host     *string `json:"host"`
	Port     *string `json:"port"`
	Path     string  `json:"path"`
	Query    *string `json:"query"`
	Fragment *string `json:"fragment"`
}

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func main() {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 4*1024*1024))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var inputs []string
	if err := json.Unmarshal(raw, &inputs); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	results := make([]Result, len(inputs))
	for i, input := range inputs {
		u, err := url.Parse(input)
		if err != nil {
			results[i] = Result{Status: "error", Error: err.Error()}
			continue
		}
		var userinfo *string
		if u.User != nil {
			decoded := u.User.Username()
			if password, hasPassword := u.User.Password(); hasPassword && password != "" {
				decoded += ":" + password
			}
			userinfo = nullable(decoded)
		}
		results[i] = Result{Status: "ok", AST: &AST{
			Scheme: nullable(u.Scheme), Userinfo: userinfo,
			Host: nullable(u.Hostname()), Port: nullable(u.Port()),
			Path: u.EscapedPath(), Query: nullable(u.RawQuery),
			Fragment: nullable(u.EscapedFragment()),
		}}
	}
	if err := json.NewEncoder(os.Stdout).Encode(results); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
