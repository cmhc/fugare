package isnil

import "testing"

type nilSample struct{}

func TestIsNil(t *testing.T) {
	var (
		nilPtr    *int
		nilMap    map[string]int
		nilSlice  []string
		nilFunc   func()
		nilChan   chan int
		nilStruct *nilSample
	)
	nonNil := 1
	nonNilMap := map[string]int{}
	nonNilSlice := []string{}
	nonNilFunc := func() {}
	nonNilChan := make(chan int)
	nonNilStruct := &nilSample{}

	cases := []struct {
		name  string
		value any
		want  bool
	}{
		{name: "untyped nil", value: nil, want: true},
		{name: "typed nil pointer", value: nilPtr, want: true},
		{name: "typed nil map", value: nilMap, want: true},
		{name: "typed nil slice", value: nilSlice, want: true},
		{name: "typed nil func", value: nilFunc, want: true},
		{name: "typed nil chan", value: nilChan, want: true},
		{name: "typed nil struct pointer", value: nilStruct, want: true},
		{name: "non-nil int", value: 0, want: false},
		{name: "non-nil string", value: "", want: false},
		{name: "non-nil bool", value: false, want: false},
		{name: "non-nil pointer", value: &nonNil, want: false},
		{name: "non-nil map", value: nonNilMap, want: false},
		{name: "non-nil slice", value: nonNilSlice, want: false},
		{name: "non-nil func", value: nonNilFunc, want: false},
		{name: "non-nil chan", value: nonNilChan, want: false},
		{name: "non-nil struct pointer", value: nonNilStruct, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsNil(tc.value); got != tc.want {
				t.Fatalf("IsNil(%#v) = %v, want %v", tc.value, got, tc.want)
			}
		})
	}
}
