package build

import (
	"reflect"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	df := `# syntax=docker/dockerfile:1
FROM alpine:3.20 AS base

# a comment
run apk add --no-cache \
    curl \
    # comment inside a continuation
    jq
ENV A=1 B="two words"
COPY ["a b.txt", "/dst/"]
CMD ["/bin/sh", "-c", "echo hi"]
ENTRYPOINT echo hello
`
	got, err := Parse(strings.NewReader(df))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 6 {
		t.Fatalf("got %d instructions: %+v", len(got), got)
	}
	want := []struct {
		cmd, raw string
		json     bool
		line     int
	}{
		{"FROM", "alpine:3.20 AS base", false, 2},
		{"RUN", "apk add --no-cache      curl      jq", false, 5},
		{"ENV", `A=1 B="two words"`, false, 9},
		{"COPY", `["a b.txt", "/dst/"]`, true, 10},
		{"CMD", `["/bin/sh", "-c", "echo hi"]`, true, 11},
		{"ENTRYPOINT", "echo hello", false, 12},
	}
	for i, w := range want {
		g := got[i]
		if g.Cmd != w.cmd || g.Raw != w.raw || g.JSON != w.json || g.Line != w.line {
			t.Errorf("instruction %d = {%s %q json=%v line=%d}, want {%s %q json=%v line=%d}",
				i, g.Cmd, g.Raw, g.JSON, g.Line, w.cmd, w.raw, w.json, w.line)
		}
	}
	if !reflect.DeepEqual(got[3].Args, []string{"a b.txt", "/dst/"}) {
		t.Errorf("COPY args = %q", got[3].Args)
	}
}

func TestParseErrors(t *testing.T) {
	for _, df := range []string{"", "# only a comment\n", "FROM\n"} {
		if _, err := Parse(strings.NewReader(df)); err == nil {
			t.Errorf("Parse(%q): want an error", df)
		}
	}
}

func TestParseKeyValues(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want [][2]string
	}{
		{"A=1", [][2]string{{"A", "1"}}},
		{`A=1 B="two words" C='x y'`, [][2]string{{"A", "1"}, {"B", "two words"}, {"C", "x y"}}},
		{`A=a\ b`, [][2]string{{"A", "a b"}}},
		{"NAME some value", [][2]string{{"NAME", "some value"}}},
		{"VERSION", [][2]string{{"VERSION", ""}}},
	} {
		got, err := parseKeyValues(tc.raw)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("parseKeyValues(%q) = %q, %v; want %q", tc.raw, got, err, tc.want)
		}
	}
	if _, err := parseKeyValues(`A="unterminated`); err == nil {
		t.Error("unterminated quote: want an error")
	}
}

func TestExpand(t *testing.T) {
	vars := map[string]string{"HOME": "/root", "V": "1.2", "EMPTY": ""}
	lookup := func(k string) (string, bool) { v, ok := vars[k]; return v, ok }
	for in, want := range map[string]string{
		"$HOME/bin":       "/root/bin",
		"${HOME}x":        "/rootx",
		"app-$V.tar":      "app-1.2.tar",
		"$UNSET-x":        "-x",
		`\$HOME`:          "$HOME",
		"cost $5":         "cost $5",
		"${EMPTY}y":       "y",
		"trailing $":      "trailing $",
		"${unterminated":  "${unterminated",
		"no variables":    "no variables",
		"$V$V":            "1.21.2",
		"path:${HOME}:$V": "path:/root:1.2",
	} {
		if got := expand(in, lookup); got != want {
			t.Errorf("expand(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCommandForm(t *testing.T) {
	shell := Instruction{Cmd: "RUN", Raw: "echo $HOME"}
	if got := commandForm(shell); !reflect.DeepEqual(got, []string{"/bin/sh", "-c", "echo $HOME"}) {
		t.Errorf("shell form = %q", got)
	}
	exec := Instruction{Cmd: "CMD", JSON: true, Args: []string{"/app", "--flag"}}
	if got := commandForm(exec); !reflect.DeepEqual(got, []string{"/app", "--flag"}) {
		t.Errorf("exec form = %q", got)
	}
}
