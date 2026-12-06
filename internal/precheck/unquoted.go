// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package precheck

import "strings"

// A2: an unquoted $name, ${...}, $(...) or `...` in an operand of a
// recursive rm, or in a find start path when find deletes, is a soft
// catch. An empty or split value turns the delete into something else.
// This is a lexical check of the raw word; nothing is expanded.
func matchUnquoted(words, raws []string) (Result, bool) {
	if len(words) == 0 || len(words) != len(raws) {
		return Result{}, false
	}
	i := commandStart(words)
	if i >= len(words) {
		return Result{}, false
	}
	switch base(words[i]) {
	case "rm":
		return unquotedRM(words[i+1:], raws[i+1:])
	case "find":
		return unquotedFind(words[i+1:], raws[i+1:])
	}
	return Result{}, false
}

func unquotedRM(words, raws []string) (Result, bool) {
	rec := false
	var ops []int
	for j := 0; j < len(words); j++ {
		w := words[j]
		if w == "--" {
			for k := j + 1; k < len(words); k++ {
				ops = append(ops, k)
			}
			break
		}
		if w == "--recursive" {
			rec = true
			continue
		}
		if strings.HasPrefix(w, "--") {
			continue
		}
		if strings.HasPrefix(w, "-") && len(w) > 1 && !strings.HasPrefix(w, "-/") {
			if strings.ContainsAny(w[1:], "rR") {
				rec = true
			}
			continue
		}
		ops = append(ops, j)
	}
	if !rec {
		return Result{}, false
	}
	for _, j := range ops {
		if name, ok := unquotedExpansion(raws[j]); ok {
			return unquotedCatch("rm -rf of an unquoted "+name, name), true
		}
	}
	return Result{}, false
}

func unquotedFind(words, raws []string) (Result, bool) {
	deletes := false
	for j, w := range words {
		w = strings.TrimPrefix(w, "\x00")
		if w == "-delete" {
			deletes = true
		}
		if (w == "-exec" || w == "-execdir" || w == "-ok" || w == "-okdir") && j+1 < len(words) && base(strings.TrimPrefix(words[j+1], "\x00")) == "rm" {
			deletes = true
		}
	}
	if !deletes {
		return Result{}, false
	}
	j := 0
	// -H -L -P -O3 -D debug come before the start paths.
	for j < len(words) {
		w := words[j]
		if w == "-H" || w == "-L" || w == "-P" || strings.HasPrefix(w, "-O") {
			j++
			continue
		}
		if w == "-D" && j+1 < len(words) {
			j += 2
			continue
		}
		break
	}
	for ; j < len(words); j++ {
		w := strings.TrimPrefix(words[j], "\x00")
		if strings.HasPrefix(w, "-") || w == "(" || w == "!" || w == "\\(" {
			break
		}
		if name, ok := unquotedExpansion(raws[j]); ok {
			return unquotedCatch("find -delete from an unquoted "+name, name), true
		}
	}
	return Result{}, false
}

func unquotedCatch(why, name string) Result {
	r := catchCase("unquoted-var", why)
	v := "name"
	if isShellName(name) {
		v = name
	}
	r.Message += ` An empty or split value changes the target. Safer: rm -rf -- "${` + v + `:?}"`
	return r
}

// unquotedExpansion reports the first expansion in raw that is outside
// single and double quotes: $name, ${...}, $(...), $1, $@, $* or `...`.
// $$, $?, $#, $! and $- never expand to empty, so they are not reported.
// $'...' and $"..." are quoting, not expansion.
func unquotedExpansion(raw string) (string, bool) {
	inS, inD := false, false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case inS:
			if c == '\'' {
				inS = false
			}
		case c == '\\':
			i++
		case c == '"':
			inD = !inD
		case inD:
		case c == '\'':
			inS = true
		case c == '`':
			return "$(...)", true
		case c == '$' && i+1 < len(raw):
			n := raw[i+1]
			switch {
			case n == '{':
				end := strings.IndexByte(raw[i+2:], '}')
				body := raw[i+2:]
				if end >= 0 {
					body = body[:end]
				}
				k := 0
				for k < len(body) && isNameCont(body[k]) {
					k++
				}
				if k > 0 && isNameStart(body[0]) {
					return body[:k], true
				}
				return "${...}", true
			case n == '(':
				if end, ok := constantEcho(raw, i+2); ok {
					i = end
					continue
				}
				return "$(...)", true
			case isNameStart(n):
				k := i + 1
				for k < len(raw) && isNameCont(raw[k]) {
					k++
				}
				return raw[i+1 : k], true
			case n >= '0' && n <= '9', n == '@', n == '*':
				return "$" + string(n), true
			}
		}
	}
	return "", false
}

func isShellName(s string) bool {
	if s == "" || !isNameStart(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isNameCont(s[i]) {
			return false
		}
	}
	return true
}

// constantEcho reports $(echo WORDS) whose words are plain literals. Its
// output is fixed text that is never empty, so it is not reported. The
// literal itself is still judged by the existing substitution checks.
// It returns the index of the closing ).
func constantEcho(raw string, start int) (int, bool) {
	end := strings.IndexByte(raw[start:], ')')
	if end < 0 {
		return 0, false
	}
	inner := strings.TrimSpace(raw[start : start+end])
	rest, ok := strings.CutPrefix(inner, "echo ")
	if !ok || strings.TrimSpace(rest) == "" || strings.ContainsAny(rest, "$`\\\"'();|&<>*?[") {
		return 0, false
	}
	return start + end, true
}
