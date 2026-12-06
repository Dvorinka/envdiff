package main

import (
	"reflect"
	"testing"
)

func TestHoistFlags(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "hoists trailing bool and value flags",
			in:   []string{"a.json", "b.json", "--root", "/srv", "--json"},
			want: []string{"--root", "/srv", "--json", "a.json", "b.json"},
		},
		{
			name: "stops hoisting at double dash",
			in:   []string{"http", "--root", ".", "--", "--json", "-v"},
			want: []string{"--root", ".", "http", "--", "--json", "-v"},
		},
		{
			name: "single dash stays positional",
			in:   []string{"-", "--json"},
			want: []string{"--json", "-"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := hoistFlags(tc.in)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("hoistFlags(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}
