package chat

import (
	"strings"
	"testing"
)

func TestLayoutWrappedInputMultiLinePromptAndCursorGeometry(t *testing.T) {
	prompt := "galt [config:ansible]> "
	longText := "Can you build me a ansible playbook that will deploy a self hosted kubernetes cluster using kubeadm and install all needed packages on a vm or hardware host from scratch? It should work for ubuntu, rocky, fedora, and arch linux."
	runes := []rune(longText)

	rows, curRow, curCol := layoutWrappedInput(prompt, runes, len(runes), 80)
	if len(rows) < 3 {
		t.Fatalf("expected long prompt to wrap across >=3 rows at 80 cols, got %d rows: %v", len(rows), rows)
	}
	if curRow != len(rows)-1 {
		t.Fatalf("expected cursor at end of buffer to land on final row %d, got %d", len(rows)-1, curRow)
	}
	if curCol <= 0 || curCol >= 80 {
		t.Fatalf("expected cursorCol within 1..79, got %d", curCol)
	}

	// Verify zero characters were clipped or dropped across the wrapped rows!
	joined := strings.Join(rows, "")
	want := prompt + longText
	if joined != want {
		t.Fatalf("wrapped rows dropped or mutated text:\ngot:  %q\nwant: %q", joined, want)
	}

	// Verify mid-buffer cursor lands on an intermediate row when moving cursor backward.
	_, midRow, midCol := layoutWrappedInput(prompt, runes, 70, 80)
	if midRow != 1 || midCol < 0 || midCol >= 79 {
		t.Fatalf("expected cursor index 70 to land on row 1, got row=%d col=%d", midRow, midCol)
	}

	// Verify word-boundary wrapping never chops "vagrant" mid-word into "va" + "grant"!
	vagrantText := "Then build a local vagrant set of vms using libvirt as the provider to test this functionality out and prove these playbooks work from start to finish."
	vRows, _, _ := layoutWrappedInput(prompt, []rune(vagrantText), len([]rune(vagrantText)), 48)
	for idx, row := range vRows {
		if strings.HasSuffix(row, "va") {
			t.Fatalf("row %d split word 'vagrant' mid-word: %q (all rows: %q)", idx, row, vRows)
		}
	}
	if strings.Join(vRows, "") != prompt+vagrantText {
		t.Fatalf("word-wrapped rows altered text:\ngot:  %q\nwant: %q", strings.Join(vRows, ""), prompt+vagrantText)
	}
}

func TestLayoutWrappedInputPreservesEmbeddedPasteNewlines(t *testing.T) {
	prompt := "galt [config:ansible]> "
	pasted := "Line one on hardware\nhost from scratch\nLine three with vagrant"
	runes := []rune(pasted)

	rows, curRow, curCol := layoutWrappedInput(prompt, runes, len(runes), 80)
	if len(rows) != 3 {
		t.Fatalf("expected 3 physical rows for 3-line paste at 80 cols, got %d: %q", len(rows), rows)
	}
	if rows[0] != prompt+"Line one on hardware" || rows[1] != "host from scratch" || rows[2] != "Line three with vagrant" {
		t.Fatalf("unexpected row split for embedded newlines: %q", rows)
	}
	if curRow != 2 || curCol != len("Line three with vagrant") {
		t.Fatalf("unexpected cursor=(%d,%d)", curRow, curCol)
	}
}
