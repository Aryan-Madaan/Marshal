package marshal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"unicode/utf8"
)

// encode is json.Marshal, except that it refuses text that is not valid UTF-8.
// json.Marshal would replace the bad bytes, and an approval would then be for
// something other than the value you hold.
func encode(value any) (json.RawMessage, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("marshal: value cannot be sent as JSON: %w", err)
	}
	// A replaced byte shows as U+FFFD, escaped or not depending on the Go
	// version. A real U+FFFD looks the same, so only then look at the value.
	replaced := bytes.ContainsRune(data, utf8.RuneError) || bytes.Contains(data, []byte(`\ufffd`))
	if !utf8.Valid(data) || replaced && !validText(reflect.ValueOf(value)) {
		return nil, errors.New("marshal: value holds text that is not valid UTF-8")
	}
	return data, nil
}

// validText reports whether every string reachable through exported fields,
// elements and keys is valid UTF-8. It is only given values that json.Marshal
// accepted, so there are no cycles along those paths.
func validText(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.String:
		return utf8.ValidString(v.String())
	case reflect.Pointer, reflect.Interface:
		return v.IsNil() || validText(v.Elem())
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return true // sent as base64, or raw JSON that was checked above
		}
		for i := range v.Len() {
			if !validText(v.Index(i)) {
				return false
			}
		}
	case reflect.Map:
		for entries := v.MapRange(); entries.Next(); {
			if !validText(entries.Key()) || !validText(entries.Value()) {
				return false
			}
		}
	case reflect.Struct:
		for i := range v.NumField() {
			field := v.Type().Field(i)
			if (field.IsExported() || field.Anonymous) && field.Tag.Get("json") != "-" && !validText(v.Field(i)) {
				return false
			}
		}
	}
	return true
}

// object encodes tool arguments, which the service takes only as a JSON object.
func object(args any) (json.RawMessage, error) {
	data, err := encode(args)
	switch {
	case err != nil:
		return nil, err
	case string(data) == "null":
		return json.RawMessage("{}"), nil
	case data[0] != '{':
		return nil, errors.New("marshal: arguments must encode to a JSON object (a struct or a map)")
	}
	return data, nil
}

// decode reads data into a new T. Numbers that land in an interface become
// json.Number, so large integers keep every digit.
func decode[T any](data []byte) (T, error) {
	var value T
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	err := decoder.Decode(&value)
	return value, err
}
