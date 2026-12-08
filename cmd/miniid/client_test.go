package main

import (
	"strings"
	"testing"
)

// The display name is checked before any server is contacted.
func TestClientNameRequired(t *testing.T) {
	for _, args := range [][]string{
		{"create", "--realm", "lab", "--client-id", "app", "--redirect-uri", "https://app.test/cb"},
		{"create", "--realm", "lab", "--client-id", "app", "--name", "  "},
	} {
		if err := cmdClient(args); err == nil || !strings.Contains(err.Error(), "--name is required") {
			t.Errorf("%v: %v", args, err)
		}
	}
	if err := cmdClient([]string{"update", "--realm", "lab", "app", "--name", ""}); err == nil || !strings.Contains(err.Error(), "cannot be empty") {
		t.Errorf("update with an empty name: %v", err)
	}
}
