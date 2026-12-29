package chat

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxDropdownRows = 8

var errInteractiveInterrupt = errors.New("chat: interactive line interrupted")

// ttyEditor implements a zero-CGO raw-mode terminal line editor with live
// below-cursor `/` slash-command and `/cmd <arg>` dropdown filtering, Up/Down
// navigation, Tab completion, command history, and multi-line paste preservation.
type ttyEditor struct {
	inFile  *os.File
	out     io.Writer
	pending []byte
	history []string
}

func newTTYEditor(stdin io.Reader, stderr io.Writer) *ttyEditor {
	inF, ok := stdin.(*os.File)
	if !ok || !isRealTerminalFile(inF) {
		return nil
	}
	outF, ok := stderr.(*os.File)
	if !ok || !isRealTerminalFile(outF) {
		return nil
	}
	return &ttyEditor{
		inFile: inF,
		out:    stderr,
	}
}

func (e *ttyEditor) AddHistory(entry string) {
	trimmed := strings.TrimSpace(entry)
	if trimmed == "" {
		return
	}
	if len(e.history) > 0 && e.history[len(e.history)-1] == trimmed {
		return
	}
	e.history = append(e.history, trimmed)
	if len(e.history) > 200 {
		e.history = e.history[len(e.history)-200:]
	}
}

func (e *ttyEditor) readByte() (byte, error) {
	if len(e.pending) > 0 {
		b := e.pending[0]
		e.pending = e.pending[1:]
		return b, nil
	}
	var buf [4096]byte
	n, err := e.inFile.Read(buf[:])
	if n > 0 {
		b := buf[0]
		if n > 1 {
			e.pending = append(e.pending, buf[1:n]...)
		}
		return b, nil
	}
	if err != nil {
		return 0, err
	}
	return 0, io.EOF
}

// readCSISequence reads an ECMA-48 CSI sequence after `ESC [` has been consumed,
// returning parameter bytes (e.g. "200", "3", "1;5") and the final byte (e.g. '~', 'A', 'C').
func (e *ttyEditor) readCSISequence() (params string, finalByte byte, err error) {
	var paramsBuf [32]byte
	paramLen := 0
	for {
		cb, cErr := e.readByte()
		if cErr != nil {
			return string(paramsBuf[:paramLen]), 0, cErr
		}
		if cb >= 0x30 && cb <= 0x3F {
			if paramLen < len(paramsBuf) {
				paramsBuf[paramLen] = cb
				paramLen++
			}
			continue
		}
		if cb >= 0x20 && cb <= 0x2F {
			// Intermediate CSI byte; continue until final byte.
			continue
		}
		if cb >= 0x40 && cb <= 0x7E {
			return string(paramsBuf[:paramLen]), cb, nil
		}
		return string(paramsBuf[:paramLen]), cb, nil
	}
}

// hasUnbracketedPasteContinuation reports whether `e.pending` already holds
// non-command prose bytes from the same kernel Read burst immediately following
// a newline (defense-in-depth for terminals without ESC[200~ bracketed paste).
func hasUnbracketedPasteContinuation(curBuf []rune, pending []byte) bool {
	if len(pending) == 0 {
		return false
	}
	curTrimmed := strings.TrimSpace(string(curBuf))
	if curTrimmed == "" || isSlashCommand(curTrimmed) || isBareExitCommand(curTrimmed) {
		return false
	}
	remTrimmed := strings.TrimLeft(string(pending), " \t\r\n")
	if remTrimmed == "" {
		return false
	}
	firstLine := remTrimmed
	if nl := strings.IndexAny(remTrimmed, "\r\n"); nl >= 0 {
		firstLine = strings.TrimSpace(remTrimmed[:nl])
	}
	if isSlashCommand(firstLine) || isBareExitCommand(firstLine) {
		return false
	}
	return true
}

func (e *ttyEditor) readRune(first byte) rune {
	if first < utf8.RuneSelf {
		return rune(first)
	}
	buf := []byte{first}
	for len(buf) < utf8.UTFMax && !utf8.FullRune(buf) {
		nb, err := e.readByte()
		if err != nil {
			break
		}
		buf = append(buf, nb)
	}
	r, _ := utf8.DecodeRune(buf)
	return r
}

// ReadLine renders prompt, edits one line in raw mode with live slash/arg
// dropdown completion (when allowCompletion is true), and returns the submitted
// line without trailing newline.
func (e *ttyEditor) ReadLine(
	ctx context.Context,
	prompt string,
	allowCompletion bool,
	completeFn func(context.Context, string) []CompletionItem,
) (line string, eof bool, err error) {
	fd := int(e.inFile.Fd())
	restore, rawErr := enableRawMode(fd)
	if rawErr != nil {
		return "", false, rawErr
	}
	// Enable XTerm Bracketed Paste Mode (DECSET 2004) so multi-line clipboard
	// pastes arrive wrapped in ESC[200~ ... ESC[201~ and stay in one single
	// input buffer instead of auto-submitting/queuing on embedded newlines.
	_, _ = io.WriteString(e.out, "\x1b[?2004h")
	defer func() {
		_, _ = io.WriteString(e.out, "\x1b[?2004l")
		restore()
	}()

	outFD := fd
	if outF, ok := e.out.(*os.File); ok {
		outFD = int(outF.Fd())
	}

	var buf []rune
	cursor := 0
	histIdx := len(e.history)
	var savedDraft []rune

	var items []CompletionItem
	selIdx := 0
	menuDismissed := false
	menuNavigated := false
	inBracketedPaste := false
	pasteEndedWithNewline := false
	prevCursorRow := 0
	prevTotalRows := 1

	recomputeMenu := func(resetSelection bool) {
		if !allowCompletion || completeFn == nil || menuDismissed {
			items = nil
			selIdx = 0
			return
		}
		cur := string(buf)
		if !strings.HasPrefix(cur, "/") {
			items = nil
			selIdx = 0
			return
		}
		// Only suppress menu computation during multi-line pastes of non-command text.
		if bytes.IndexByte(e.pending, '\n') >= 0 && strings.Contains(cur[1:], "/") {
			items = nil
			selIdx = 0
			return
		}
		items = completeFn(ctx, cur)
		if resetSelection {
			selIdx = 0
			menuNavigated = false
		} else if selIdx >= len(items) {
			selIdx = maxEditorInt(0, len(items)-1)
		}
	}

	moveToPromptOrigin := func(out *bytes.Buffer) {
		out.WriteByte('\r')
		if prevCursorRow > 0 {
			fmt.Fprintf(out, "\x1b[%dA", prevCursorRow)
		}
	}

	render := func() {
		cols := terminalColumns(outFD)
		physRows, cursorRow, cursorCol := layoutWrappedInput(prompt, buf, cursor, cols)
		menuRows := formatDropdownLines(items, selIdx, cols)

		allRows := make([]string, 0, len(physRows)+len(menuRows))
		allRows = append(allRows, physRows...)
		allRows = append(allRows, menuRows...)

		var out bytes.Buffer
		moveToPromptOrigin(&out)

		totalToPaint := maxEditorInt(len(allRows), prevTotalRows)
		for rIdx := 0; rIdx < totalToPaint; rIdx++ {
			if rIdx > 0 {
				out.WriteString("\r\n")
			}
			out.WriteString("\x1b[2K")
			if rIdx < len(allRows) {
				out.WriteString(allRows[rIdx])
			}
		}

		lastPaintedRow := totalToPaint - 1
		if up := lastPaintedRow - cursorRow; up > 0 {
			fmt.Fprintf(&out, "\x1b[%dA", up)
		}
		out.WriteByte('\r')
		if cursorCol > 0 {
			fmt.Fprintf(&out, "\x1b[%dC", cursorCol)
		}

		prevCursorRow = cursorRow
		prevTotalRows = len(allRows)
		_, _ = e.out.Write(out.Bytes())
	}

	clearDropdown := func() {
		cols := terminalColumns(outFD)
		physRows, cursorRow, cursorCol := layoutWrappedInput(prompt, buf, cursor, cols)
		if prevTotalRows <= len(physRows) {
			return
		}
		var out bytes.Buffer
		moveToPromptOrigin(&out)
		for rIdx := 0; rIdx < prevTotalRows; rIdx++ {
			if rIdx > 0 {
				out.WriteString("\r\n")
			}
			out.WriteString("\x1b[2K")
			if rIdx < len(physRows) {
				out.WriteString(physRows[rIdx])
			}
		}
		if up := (prevTotalRows - 1) - cursorRow; up > 0 {
			fmt.Fprintf(&out, "\x1b[%dA", up)
		}
		out.WriteByte('\r')
		if cursorCol > 0 {
			fmt.Fprintf(&out, "\x1b[%dC", cursorCol)
		}
		prevCursorRow = cursorRow
		prevTotalRows = len(physRows)
		_, _ = e.out.Write(out.Bytes())
	}

	finishLine := func() string {
		items = nil
		cols := terminalColumns(outFD)
		physRows, _, _ := layoutWrappedInput(prompt, buf, len(buf), cols)

		var out bytes.Buffer
		moveToPromptOrigin(&out)

		totalToPaint := maxEditorInt(len(physRows), prevTotalRows)
		for rIdx := 0; rIdx < totalToPaint; rIdx++ {
			if rIdx > 0 {
				out.WriteString("\r\n")
			}
			out.WriteString("\x1b[2K")
			if rIdx < len(physRows) {
				out.WriteString(physRows[rIdx])
			}
		}
		// Position cursor at the end of the final wrapped input row, then emit newline.
		lastInputRow := len(physRows) - 1
		if up := (totalToPaint - 1) - lastInputRow; up > 0 {
			fmt.Fprintf(&out, "\x1b[%dA", up)
		}
		out.WriteString("\r\n")
		prevCursorRow = 0
		prevTotalRows = 1
		_, _ = e.out.Write(out.Bytes())
		return string(buf)
	}

	applyCompletion := func(it CompletionItem) (submitNow bool) {
		buf = []rune(it.InsertText)
		cursor = len(buf)
		menuDismissed = false
		if strings.HasSuffix(it.InsertText, " ") {
			recomputeMenu(true)
			render()
			return false
		}
		return true
	}

	render()

	for {
		if err := ctx.Err(); err != nil {
			clearDropdown()
			return "", false, err
		}

		b, rErr := e.readByte()
		if rErr != nil {
			clearDropdown()
			if errors.Is(rErr, io.EOF) {
				if len(buf) == 0 {
					_, _ = io.WriteString(e.out, "\r\n")
					return "", true, nil
				}
				return finishLine(), false, nil
			}
			return "", false, rErr
		}

		// Inside an XTerm bracketed paste (ESC[200~ ... ESC[201~), buffer all
		// text—including embedded newlines—into `buf` without submitting so the
		// user can review, edit, or extend the pasted prompt before pressing Enter.
		if inBracketedPaste {
			switch b {
			case 3: // Ctrl-C aborts even mid-paste
				inBracketedPaste = false
				items = nil
				clearDropdown()
				_, _ = io.WriteString(e.out, "^C\r\n")
				return "", false, errInteractiveInterrupt
			case 27: // Check for ESC[201~ end-of-paste marker
				seq1, err1 := e.readByte()
				if err1 != nil {
					continue
				}
				if seq1 == '[' {
					params, finalB, _ := e.readCSISequence()
					if finalB == '~' && params == "201" {
						inBracketedPaste = false
						if pasteEndedWithNewline && cursor > 0 && buf[cursor-1] == '\n' {
							buf = append(buf[:cursor-1], buf[cursor:]...)
							cursor--
						}
						pasteEndedWithNewline = false
						menuDismissed = false
						recomputeMenu(true)
						render()
					}
				}
			case '\r', '\n':
				if b == '\r' && len(e.pending) > 0 && e.pending[0] == '\n' {
					e.pending = e.pending[1:]
				}
				buf = append(buf[:cursor], append([]rune{'\n'}, buf[cursor:]...)...)
				cursor++
				pasteEndedWithNewline = true
				if len(e.pending) == 0 {
					render()
				}
			case '\t':
				spaces := []rune{' ', ' ', ' ', ' '}
				buf = append(buf[:cursor], append(spaces, buf[cursor:]...)...)
				cursor += len(spaces)
				pasteEndedWithNewline = false
				if len(e.pending) == 0 {
					render()
				}
			default:
				r := e.readRune(b)
				if r != utf8.RuneError && unicode.IsPrint(r) {
					buf = append(buf[:cursor], append([]rune{r}, buf[cursor:]...)...)
					cursor++
					pasteEndedWithNewline = false
					if len(e.pending) == 0 {
						render()
					}
				}
			}
			continue
		}

		switch b {
		case 3: // Ctrl-C
			items = nil
			clearDropdown()
			_, _ = io.WriteString(e.out, "^C\r\n")
			if len(buf) > 0 {
				return "", false, errInteractiveInterrupt
			}
			return "", true, nil

		case 4: // Ctrl-D
			if len(buf) == 0 {
				items = nil
				clearDropdown()
				_, _ = io.WriteString(e.out, "\r\n")
				return "", true, nil
			}
			if cursor < len(buf) {
				buf = append(buf[:cursor], buf[cursor+1:]...)
				recomputeMenu(true)
				render()
			}

		case '\r', '\n':
			// Swallow paired '\n' immediately following '\r' in CRLF pastes.
			if b == '\r' && len(e.pending) > 0 && e.pending[0] == '\n' {
				e.pending = e.pending[1:]
			}
			// If `e.pending` just drained at a kernel PTY Read() chunk boundary during
			// an unbracketed multi-line paste, peek up to 5ms for any remaining burst bytes.
			if len(e.pending) == 0 && len(buf) > 0 && hasInputWithin(fd, 5) {
				var more [4096]byte
				if n, _ := e.inFile.Read(more[:]); n > 0 {
					e.pending = append(e.pending, more[:n]...)
					if b == '\r' && len(e.pending) > 0 && e.pending[0] == '\n' {
						e.pending = e.pending[1:]
					}
				}
			}
			// Defense-in-depth for terminals without ESC[200~ bracketed paste:
			// if more non-command prose lines are already buffered in the same
			// Read burst, keep them together in one multi-line prompt buffer.
			if hasUnbracketedPasteContinuation(buf, e.pending) {
				buf = append(buf[:cursor], append([]rune{'\n'}, buf[cursor:]...)...)
				cursor++
				items = nil
				if len(e.pending) == 0 {
					render()
				}
				continue
			}
			if len(items) > 0 && selIdx >= 0 && selIdx < len(items) {
				curText := strings.TrimSpace(string(buf))
				hasSpace := strings.ContainsAny(string(buf), " \t")
				chosen := items[selIdx]
				// Accept highlighted dropdown item on Enter when:
				//   - user moved with Up/Down/Tab, OR
				//   - user is on `/` or a partial command name (e.g. `/mo` -> `/model `), OR
				//   - user is in an argument menu with an exact/partial match selected after navigating.
				if menuNavigated || (!hasSpace && (!IsExactSlashCommand(curText) || chosen.HasArgMenu && curText == "/")) {
					if !applyCompletion(chosen) {
						continue
					}
				} else if !hasSpace && IsExactSlashCommand(curText) && chosen.HasArgMenu && curText == chosen.Display {
					// Exact command like `/model` + Enter without space: open its choices menu right away!
					if !applyCompletion(chosen) {
						continue
					}
				} else if hasSpace && strings.HasSuffix(chosen.InsertText, " ") && string(buf) != chosen.InsertText &&
					strings.HasPrefix(strings.ToLower(chosen.InsertText), strings.ToLower(string(buf))) {
					// Multi-token prefix item ending in space (e.g. `/key set chat` -> `/key set chatgpt `): insert without submitting!
					if !applyCompletion(chosen) {
						continue
					}
				}
			}
			return finishLine(), false, nil

		case '\t': // Tab completion
			if len(items) == 0 && strings.HasPrefix(string(buf), "/") {
				menuDismissed = false
				recomputeMenu(true)
			}
			if len(items) > 0 && selIdx >= 0 && selIdx < len(items) {
				chosen := items[selIdx]
				buf = []rune(chosen.InsertText)
				cursor = len(buf)
				menuDismissed = false
				if chosen.HasArgMenu || strings.HasSuffix(chosen.InsertText, " ") {
					recomputeMenu(true)
				} else {
					items = nil
				}
				render()
			}

		case 127, 8: // Backspace / Ctrl-H
			if cursor > 0 {
				buf = append(buf[:cursor-1], buf[cursor:]...)
				cursor--
				menuDismissed = false
				recomputeMenu(true)
				render()
			}

		case 1: // Ctrl-A (Home)
			cursor = 0
			render()

		case 5: // Ctrl-E (End)
			cursor = len(buf)
			render()

		case 21: // Ctrl-U (clear before cursor)
			if cursor > 0 {
				buf = buf[cursor:]
				cursor = 0
				menuDismissed = false
				recomputeMenu(true)
				render()
			}

		case 11: // Ctrl-K (clear after cursor)
			if cursor < len(buf) {
				buf = buf[:cursor]
				recomputeMenu(true)
				render()
			}

		case 23: // Ctrl-W (delete previous word)
			if cursor > 0 {
				orig := cursor
				for cursor > 0 && unicode.IsSpace(buf[cursor-1]) {
					cursor--
				}
				for cursor > 0 && !unicode.IsSpace(buf[cursor-1]) {
					cursor--
				}
				buf = append(buf[:cursor], buf[orig:]...)
				menuDismissed = false
				recomputeMenu(true)
				render()
			}

		case 12: // Ctrl-L (clear screen & redraw)
			_, _ = io.WriteString(e.out, "\x1b[2J\x1b[H")
			prevCursorRow = 0
			prevTotalRows = 1
			render()

		case 14: // Ctrl-N (next item)
			if len(items) > 0 {
				selIdx = (selIdx + 1) % len(items)
				menuNavigated = true
				render()
			}

		case 16: // Ctrl-P (previous item)
			if len(items) > 0 {
				selIdx = (selIdx - 1 + len(items)) % len(items)
				menuNavigated = true
				render()
			}

		case 27: // ESC or ANSI CSI / SS3 sequence
			if len(e.pending) == 0 && !hasInputWithin(fd, 35) {
				// Standalone Esc: dismiss dropdown if open.
				if len(items) > 0 {
					menuDismissed = true
					items = nil
					render()
				}
				continue
			}
			seq1, err1 := e.readByte()
			if err1 != nil {
				continue
			}
			var params string
			var finalB byte
			if seq1 == '[' {
				var csiErr error
				params, finalB, csiErr = e.readCSISequence()
				if csiErr != nil && finalB == 0 {
					continue
				}
			} else if seq1 == 'O' {
				b2, err2 := e.readByte()
				if err2 != nil {
					continue
				}
				finalB = b2
			} else {
				continue
			}

			switch finalB {
			case 'A': // Up arrow
				if len(items) > 0 {
					selIdx = (selIdx - 1 + len(items)) % len(items)
					menuNavigated = true
					render()
				} else if len(e.history) > 0 && histIdx > 0 {
					if histIdx == len(e.history) {
						savedDraft = append([]rune(nil), buf...)
					}
					histIdx--
					buf = []rune(e.history[histIdx])
					cursor = len(buf)
					render()
				}
			case 'B': // Down arrow
				if len(items) > 0 {
					selIdx = (selIdx + 1) % len(items)
					menuNavigated = true
					render()
				} else if histIdx < len(e.history) {
					histIdx++
					if histIdx == len(e.history) {
						buf = append([]rune(nil), savedDraft...)
					} else {
						buf = []rune(e.history[histIdx])
					}
					cursor = len(buf)
					render()
				}
			case 'C': // Right arrow (Ctrl-Right jumps word)
				if strings.HasSuffix(params, ";5") {
					for cursor < len(buf) && unicode.IsSpace(buf[cursor]) {
						cursor++
					}
					for cursor < len(buf) && !unicode.IsSpace(buf[cursor]) {
						cursor++
					}
					render()
				} else if cursor < len(buf) {
					cursor++
					render()
				}
			case 'D': // Left arrow (Ctrl-Left jumps word)
				if strings.HasSuffix(params, ";5") {
					for cursor > 0 && unicode.IsSpace(buf[cursor-1]) {
						cursor--
					}
					for cursor > 0 && !unicode.IsSpace(buf[cursor-1]) {
						cursor--
					}
					render()
				} else if cursor > 0 {
					cursor--
					render()
				}
			case 'H': // Home
				cursor = 0
				render()
			case 'F': // End
				cursor = len(buf)
				render()
			case 'Z': // Shift-Tab (previous item)
				if len(items) > 0 {
					selIdx = (selIdx - 1 + len(items)) % len(items)
					menuNavigated = true
					render()
				}
			case '~':
				switch params {
				case "200": // Start of XTerm Bracketed Paste
					inBracketedPaste = true
					pasteEndedWithNewline = false
				case "201": // End of XTerm Bracketed Paste
					inBracketedPaste = false
					pasteEndedWithNewline = false
					recomputeMenu(true)
					render()
				case "3": // Delete
					if cursor < len(buf) {
						buf = append(buf[:cursor], buf[cursor+1:]...)
						recomputeMenu(true)
						render()
					}
				case "1", "7": // Home
					cursor = 0
					render()
				case "4", "8": // End
					cursor = len(buf)
					render()
				}
			}

		default:
			r := e.readRune(b)
			if r == utf8.RuneError || !unicode.IsPrint(r) {
				continue
			}
			buf = append(buf[:cursor], append([]rune{r}, buf[cursor:]...)...)
			cursor++
			menuDismissed = false
			recomputeMenu(true)
			render()
		}
	}
}

func formatDropdownLines(items []CompletionItem, selIdx int, cols int) []string {
	if len(items) == 0 {
		return nil
	}
	maxContentCols := maxEditorInt(30, cols-2)

	// Sliding window around selIdx when there are more than maxDropdownRows items.
	start := 0
	if len(items) > maxDropdownRows {
		start = selIdx - maxDropdownRows/2
		if start < 0 {
			start = 0
		}
		if start+maxDropdownRows > len(items) {
			start = len(items) - maxDropdownRows
		}
	}
	end := start + maxDropdownRows
	if end > len(items) {
		end = len(items)
	}

	dispWidth := 14
	for i := start; i < end; i++ {
		if w := len([]rune(items[i].Display)); w+2 > dispWidth {
			dispWidth = w + 2
		}
	}
	if dispWidth > maxContentCols/2 {
		dispWidth = maxContentCols / 2
	}

	var rows []string
	for i := start; i < end; i++ {
		it := items[i]
		disp := padOrTrimRunes(it.Display, dispWidth)
		prefix := "    "
		if i == selIdx {
			prefix = "  > "
		}
		remCols := maxContentCols - len([]rune(prefix)) - dispWidth - 1
		desc := ""
		if remCols > 6 && it.Description != "" {
			desc = " " + trimRunesPlain(it.Description, remCols)
		}
		plainRow := prefix + disp + desc
		if i == selIdx {
			// Bold cyan highlight for active selection + dim description.
			rows = append(rows, "\x1b[1;36m"+prefix+disp+"\x1b[0m\x1b[2m"+desc+"\x1b[0m")
		} else {
			rows = append(rows, "\x1b[36m"+prefix+disp+"\x1b[0m\x1b[2m"+desc+"\x1b[0m")
		}
		_ = plainRow
	}

	footer := fmt.Sprintf("    [%d/%d] ↑/↓ move • Tab/Enter select • Esc dismiss", selIdx+1, len(items))
	rows = append(rows, "\x1b[2m"+trimRunesPlain(footer, maxContentCols)+"\x1b[0m")
	return rows
}

// layoutWrappedInput breaks prompt + buf across physical terminal rows of
// max(20, cols-1) display columns so long pasted/typed prompts wrap cleanly on
// word boundaries (falling back to character wrap only for single tokens wider
// than wrapCols) and honor embedded '\n' paste line breaks without clipping or
// chopping words like "vagrant" into "va" + "grant" at the right margin.
func layoutWrappedInput(prompt string, buf []rune, cursor int, cols int) (rows []string, cursorRow int, cursorCol int) {
	wrapCols := maxEditorInt(20, cols-1)
	if cursor < 0 {
		cursor = 0
	}
	if cursor > len(buf) {
		cursor = len(buf)
	}

	var curBuf strings.Builder
	curRow := 0
	curCol := 0

	flushRow := func() {
		rows = append(rows, curBuf.String())
		curBuf.Reset()
		curRow++
		curCol = 0
	}

	appendRune := func(r rune) {
		if r == '\n' {
			flushRow()
			return
		}
		w := runeCellWidth(r)
		if curCol+w > wrapCols && curCol > 0 {
			flushRow()
		}
		curBuf.WriteRune(r)
		curCol += w
	}

	for _, r := range prompt {
		appendRune(r)
	}

	isBreakRune := func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n'
	}

	for i := 0; i < len(buf); i++ {
		// At the start of a word, wrap onto a fresh row beforehand if the word
		// would cross wrapCols (unless the word itself is wider than wrapCols).
		if !isBreakRune(buf[i]) && (i == 0 || isBreakRune(buf[i-1])) {
			wordWidth := 0
			for j := i; j < len(buf) && !isBreakRune(buf[j]); j++ {
				wordWidth += runeCellWidth(buf[j])
				if wordWidth > wrapCols {
					break
				}
			}
			if curCol > 0 && curCol+wordWidth > wrapCols && wordWidth <= wrapCols {
				flushRow()
			}
		}

		if i == cursor {
			if buf[i] != '\n' && curCol+runeCellWidth(buf[i]) > wrapCols && curCol > 0 {
				flushRow()
			}
			cursorRow = curRow
			cursorCol = curCol
		}
		appendRune(buf[i])
	}

	if cursor == len(buf) {
		if curCol >= wrapCols {
			flushRow()
		}
		cursorRow = curRow
		cursorCol = curCol
	}

	rows = append(rows, curBuf.String())
	return rows, cursorRow, cursorCol
}

func runeCellWidth(r rune) int {
	if r < 32 {
		return 0
	}
	// Basic East Asian Wide / Fullwidth & emoji cell width approximation (zero-CGO).
	if (r >= 0x1100 && r <= 0x115F) ||
		(r >= 0x2E80 && r <= 0xA4CF && r != 0x303F) ||
		(r >= 0xAC00 && r <= 0xD7A3) ||
		(r >= 0xF900 && r <= 0xFAFF) ||
		(r >= 0xFE10 && r <= 0xFE19) ||
		(r >= 0xFE30 && r <= 0xFE6F) ||
		(r >= 0xFF00 && r <= 0xFF60) ||
		(r >= 0xFFE0 && r <= 0xFFE6) ||
		(r >= 0x1F300 && r <= 0x1FAFF) {
		return 2
	}
	return 1
}

func padOrTrimRunes(s string, width int) string {
	r := []rune(s)
	if len(r) > width {
		if width <= 1 {
			return string(r[:width])
		}
		return string(r[:width-1]) + "…"
	}
	return s + strings.Repeat(" ", width-len(r))
}

func trimRunesPlain(s string, maxCols int) string {
	r := []rune(s)
	if len(r) <= maxCols {
		return s
	}
	if maxCols <= 1 {
		return ""
	}
	return string(r[:maxCols-1]) + "…"
}

func runeDisplayCols(s string) int {
	return len([]rune(s))
}

func maxEditorInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
