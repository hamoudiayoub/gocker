// Package build implements `gocker build`: it reads a subset of the
// Dockerfile syntax and builds an image layer by layer.
//
// Supported instructions: FROM (one stage; "scratch" allowed; "AS name"
// ignored), RUN, COPY and ADD (local files only, no archive extraction or
// URL), ENV, ARG, WORKDIR, USER, CMD, ENTRYPOINT, STOPSIGNAL; EXPOSE, LABEL,
// MAINTAINER and VOLUME are accepted and ignored. RUN, CMD and ENTRYPOINT
// take the shell form (run with /bin/sh -c) or the JSON exec form.
// Variables ($VAR, ${VAR}) from ENV and ARG are expanded in FROM, COPY,
// ADD, ENV, WORKDIR, USER and STOPSIGNAL.
//
// Each RUN executes in a real temporary container of the image built so far
// (internal/shim), and its OverlayFS writable layer becomes the new layer
// (storage.DiffTar converts whiteouts back to the OCI format). COPY and ADD
// build a layer directly from the build context. The result is stored with
// image.Store.Commit and can be run like any pulled image.
package build

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Instruction is one Dockerfile instruction.
type Instruction struct {
	// Line is the line number where the instruction starts.
	Line int
	// Cmd is the instruction name in upper case: FROM, RUN...
	Cmd string
	// Raw is the rest of the instruction, continuation lines joined.
	Raw string
	// JSON is set when Raw is a JSON array of strings (exec form), then in Args.
	JSON bool
	// Args are the JSON array elements, or Raw split on white space.
	Args []string
}

// Parse reads a Dockerfile: comment lines (#) and blank lines are skipped,
// a line ending with a backslash continues on the next line, instruction
// names are case-insensitive.
func Parse(r io.Reader) ([]Instruction, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	var out []Instruction
	var cur strings.Builder
	start, lineNo := 0, 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimRight(sc.Text(), " \t\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue // comments and blank lines, also inside continuations
		}
		if cur.Len() == 0 {
			start = lineNo
		}
		if strings.HasSuffix(line, `\`) {
			cur.WriteString(strings.TrimSuffix(line, `\`))
			cur.WriteString(" ")
			continue
		}
		cur.WriteString(line)
		ins, err := parseInstruction(start, cur.String())
		if err != nil {
			return nil, err
		}
		out = append(out, ins)
		cur.Reset()
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if cur.Len() > 0 {
		ins, err := parseInstruction(start, cur.String())
		if err != nil {
			return nil, err
		}
		out = append(out, ins)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("the Dockerfile has no instruction")
	}
	return out, nil
}

func parseInstruction(line int, text string) (Instruction, error) {
	text = strings.TrimSpace(text)
	name, rest, _ := strings.Cut(text, " ")
	if i := strings.IndexAny(name, "\t"); i >= 0 {
		name, rest = name[:i], name[i+1:]+" "+rest
	}
	ins := Instruction{Line: line, Cmd: strings.ToUpper(name), Raw: strings.TrimSpace(rest)}
	if ins.Raw == "" {
		return ins, fmt.Errorf("line %d: %s needs arguments", line, ins.Cmd)
	}
	if strings.HasPrefix(ins.Raw, "[") {
		var arr []string
		if err := json.Unmarshal([]byte(ins.Raw), &arr); err == nil {
			ins.JSON, ins.Args = true, arr
			return ins, nil
		}
	}
	ins.Args = strings.Fields(ins.Raw)
	return ins, nil
}

// splitWords splits s on white space, honouring double and single quotes
// and backslash escapes (for ENV and ARG key=value lists).
func splitWords(s string) ([]string, error) {
	var words []string
	var cur strings.Builder
	inWord := false
	var quote rune
	escaped := false
	for _, c := range s {
		switch {
		case escaped:
			cur.WriteRune(c)
			escaped = false
		case c == '\\' && quote != '\'':
			escaped, inWord = true, true
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				cur.WriteRune(c)
			}
		case c == '"' || c == '\'':
			quote, inWord = c, true
		case c == ' ' || c == '\t':
			if inWord {
				words = append(words, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteRune(c)
			inWord = true
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("unterminated quote in %q", s)
	}
	if inWord {
		words = append(words, cur.String())
	}
	return words, nil
}

// parseKeyValues parses ENV/LABEL/ARG arguments: "K=V K2=V2" (quotes
// allowed) or the legacy "K value with spaces" form.
func parseKeyValues(raw string) ([][2]string, error) {
	first, rest, hasRest := strings.Cut(strings.TrimSpace(raw), " ")
	if !strings.Contains(first, "=") {
		if !hasRest {
			return [][2]string{{first, ""}}, nil
		}
		v, err := splitWords(rest)
		if err != nil {
			return nil, err
		}
		return [][2]string{{first, strings.Join(v, " ")}}, nil
	}
	words, err := splitWords(raw)
	if err != nil {
		return nil, err
	}
	var kv [][2]string
	for _, w := range words {
		k, v, ok := strings.Cut(w, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("invalid key=value %q", w)
		}
		kv = append(kv, [2]string{k, v})
	}
	return kv, nil
}

// expand replaces $VAR and ${VAR} with their values from lookup (empty when
// unset); "\$" is a literal dollar sign.
func expand(s string, lookup func(string) (string, bool)) string {
	const marker = "\x00dollar\x00"
	s = strings.ReplaceAll(s, `\$`, marker)
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '$' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		var name string
		j := i + 1
		if s[j] == '{' {
			end := strings.IndexByte(s[j:], '}')
			if end < 0 {
				b.WriteByte(s[i])
				continue
			}
			name, j = s[j+1:j+end], j+end+1
		} else {
			k := j
			for k < len(s) && (s[k] == '_' || s[k] >= 'a' && s[k] <= 'z' || s[k] >= 'A' && s[k] <= 'Z' || k > j && s[k] >= '0' && s[k] <= '9') {
				k++
			}
			if k == j {
				b.WriteByte(s[i])
				continue
			}
			name, j = s[j:k], k
		}
		v, _ := lookup(name)
		b.WriteString(v)
		i = j - 1
	}
	return strings.ReplaceAll(b.String(), marker, "$")
}
