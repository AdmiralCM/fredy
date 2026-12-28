package main

import (
	"flag"
	"reflect"
	"testing"
)

func TestParseFlagsAfterPositional(t *testing.T) {
	for _, tc := range []struct {
		args, pos []string
		send      bool
	}{
		{[]string{"fall", "--send"}, []string{"fall"}, true},
		{[]string{"--send", "fall", "a", "b"}, []string{"fall", "a", "b"}, true},
		{[]string{"-", "--x", "1", "b"}, []string{"-", "b"}, false},
		{[]string{"fall", "--", "--send"}, []string{"fall", "--send"}, false},
		{nil, []string{}, false},
	} {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		send := fs.Bool("send", false, "")
		fs.String("x", "", "")
		parse(fs, tc.args)
		if *send != tc.send || !reflect.DeepEqual(fs.Args(), tc.pos) {
			t.Errorf("%v: send=%v args=%v", tc.args, *send, fs.Args())
		}
	}
}
