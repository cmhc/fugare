// Package isnil provides a single nil check that also recognizes non-nil
// interfaces holding typed nil pointers, funcs, maps, slices, or channels.
package isnil

import "reflect"

// IsNil reports whether value is nil, including a non-nil interface holding a
// typed nil pointer or func.
func IsNil(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}
