// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package precheck

import "strings"

// assignedDelete puts a plain literal assignment made earlier in the same
// script into the operands of a later rm or find, then asks the ordinary
// rules again. `R=/; rm -rf $R` is rm -rf / and gets the same hard block.
// Only a hard block is returned from here. Every other verdict is left to
// the rules that read the text as written.
//
// The check is lexical. Nothing is expanded or run. A value that holds $
// or a backquote is unknown, so the name is dropped. A subshell works on
// its own copy of the names. A prefix assignment (R=/ cmd) is not a
// shell variable for the next command, so it is not kept.
func assignedDelete(text string) (Result, bool) {
	bind := map[string]string{}
	var stack []map[string]string
	for _, c := range commandWords(text) {
		if c.openSub {
			stack = append(stack, bind)
			inner := make(map[string]string, len(bind))
			for k, v := range bind {
				inner[k] = v
			}
			bind = inner
			continue
		}
		if c.closeSub {
			if n := len(stack); n > 0 {
				bind = stack[n-1]
				stack = stack[:n-1]
			}
			continue
		}
		if len(bind) > 0 {
			if words, changed := substAssigned(c.words, bind); changed {
				if r, ok := match(words); ok && r.Action == "hardblock" {
					return r, true
				}
			}
		}
		noteAssigned(bind, c.words)
	}
	return Result{}, false
}

// substAssigned rewrites rm and find operands that start with a bound
// $name or ${name}. A single-quoted word is a literal and is left alone.
func substAssigned(words []string, bind map[string]string) ([]string, bool) {
	i := commandStart(words)
	if i >= len(words) {
		return nil, false
	}
	switch base(words[i]) {
	case "rm", "find":
	default:
		return nil, false
	}
	out := append([]string(nil), words...)
	changed := false
	for j := i + 1; j < len(out); j++ {
		if got, ok := assignedWord(out[j], bind); ok {
			out[j] = got
			changed = true
		}
	}
	return out, changed
}

// assignedWord resolves one word of the form $name, ${name}, ${name:?…}
// or ${name:-…}, with an optional literal tail such as /* or /build.
func assignedWord(w string, bind map[string]string) (string, bool) {
	if !strings.HasPrefix(w, "$") || len(w) < 2 {
		return "", false
	}
	name, rest := "", ""
	if w[1] == '{' {
		end := strings.IndexByte(w, '}')
		if end < 0 {
			return "", false
		}
		var op string
		name, op = ident(w[2:end])
		switch {
		case op == "":
		case strings.HasPrefix(op, ":?"), strings.HasPrefix(op, "?"),
			strings.HasPrefix(op, ":-"), strings.HasPrefix(op, "-"):
			// The value is set and not empty, so the default is not used.
		default:
			return "", false
		}
		rest = w[end+1:]
	} else {
		name, rest = ident(w[1:])
	}
	if name == "" || strings.ContainsAny(rest, "$`") {
		return "", false
	}
	val, ok := bind[name]
	if !ok || val == "" {
		return "", false
	}
	// R=/ with $R/* is /*, not //*: the rules below compare exact text.
	if strings.HasPrefix(rest, "/") {
		val = strings.TrimRight(val, "/")
	}
	return val + rest, true
}

// noteAssigned records what one command does to the names. A command made
// only of assignments sets them, and so does export, declare, typeset,
// local or readonly with NAME=value. Any other command that names a bound
// variable as a bare word (read R, unset R, for R in …, printf -v R) may
// change it, so that name is dropped. R+=x drops R as well.
func noteAssigned(bind map[string]string, words []string) {
	if len(words) == 0 {
		return
	}
	set := func(w string) {
		k, v, ok := splitAssign(w)
		if !ok {
			return
		}
		if strings.HasSuffix(k, "+") {
			delete(bind, strings.TrimSuffix(k, "+"))
			return
		}
		if !isShellName(k) {
			return
		}
		v = strings.TrimPrefix(v, "\x00")
		if strings.ContainsAny(v, "$`") {
			delete(bind, k)
			return
		}
		bind[k] = v
	}
	plain := true
	for _, w := range words {
		if !assignWord(w) {
			plain = false
			break
		}
	}
	if plain {
		for _, w := range words {
			set(w)
		}
		return
	}
	switch base(words[0]) {
	case "export", "declare", "typeset", "local", "readonly":
		for _, w := range words[1:] {
			if assignWord(w) {
				set(w)
			}
		}
		return
	}
	for _, w := range words {
		w = strings.TrimPrefix(w, "\x00")
		if assignWord(w) {
			// A prefix assignment does not outlive its command, but a
			// name+= or a re-assignment inside a compound line may.
			k, _, _ := splitAssign(w)
			delete(bind, strings.TrimSuffix(k, "+"))
			continue
		}
		delete(bind, w)
	}
}

// assignWord is NAME=value or NAME+=value.
func assignWord(w string) bool {
	k, _, ok := splitAssign(w)
	return ok && isShellName(strings.TrimSuffix(k, "+"))
}
