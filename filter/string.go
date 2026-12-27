package filter

import (
	"bytes"
	"slices"
	"unicode/utf8"
)

// String formats f in RFC 4515 string form.
func (f *And) String() string { return formatFilter(f) }

// String formats f in RFC 4515 string form.
func (f *Or) String() string { return formatFilter(f) }

// String formats f in RFC 4515 string form.
func (f *Not) String() string { return formatFilter(f) }

// String formats f in RFC 4515 string form.
func (f *Equal) String() string { return formatFilter(f) }

// String formats f in RFC 4515 string form.
func (f *Substrings) String() string { return formatFilter(f) }

// String formats f in RFC 4515 string form.
func (f *GreaterOrEqual) String() string { return formatFilter(f) }

// String formats f in RFC 4515 string form.
func (f *LessOrEqual) String() string { return formatFilter(f) }

// String formats f in RFC 4515 string form.
func (f *Present) String() string { return formatFilter(f) }

// String formats f in RFC 4515 string form.
func (f *ApproxMatch) String() string { return formatFilter(f) }

// String formats f in RFC 4515 string form.
func (f *ExtensibleMatch) String() string { return formatFilter(f) }

// MarshalText implements [encoding.TextMarshaler].
func (f *And) MarshalText() ([]byte, error) { return marshalFilter(f) }

// MarshalText implements [encoding.TextMarshaler].
func (f *Or) MarshalText() ([]byte, error) { return marshalFilter(f) }

// MarshalText implements [encoding.TextMarshaler].
func (f *Not) MarshalText() ([]byte, error) { return marshalFilter(f) }

// MarshalText implements [encoding.TextMarshaler].
func (f *Equal) MarshalText() ([]byte, error) { return marshalFilter(f) }

// MarshalText implements [encoding.TextMarshaler].
func (f *Substrings) MarshalText() ([]byte, error) { return marshalFilter(f) }

// MarshalText implements [encoding.TextMarshaler].
func (f *GreaterOrEqual) MarshalText() ([]byte, error) { return marshalFilter(f) }

// MarshalText implements [encoding.TextMarshaler].
func (f *LessOrEqual) MarshalText() ([]byte, error) { return marshalFilter(f) }

// MarshalText implements [encoding.TextMarshaler].
func (f *Present) MarshalText() ([]byte, error) { return marshalFilter(f) }

// MarshalText implements [encoding.TextMarshaler].
func (f *ApproxMatch) MarshalText() ([]byte, error) { return marshalFilter(f) }

// MarshalText implements [encoding.TextMarshaler].
func (f *ExtensibleMatch) MarshalText() ([]byte, error) { return marshalFilter(f) }

// formatFilter formats f into a stack-allocated buffer for common filter sizes.
func formatFilter(f Filter) string {
	var buf [128]byte
	b, _ := f.AppendText(buf[:0])
	return string(b)
}

// marshalFilter marshals f to its RFC 4515 text bytes.
func marshalFilter(f Filter) ([]byte, error) {
	b, err := f.AppendText(nil)
	if err != nil {
		return nil, err
	}
	if b == nil {
		return []byte{}, nil
	}
	return b, nil
}

// AppendText implements [encoding.TextAppender].
func (f *And) AppendText(b []byte) ([]byte, error) {
	if f == nil {
		return b, nil
	}
	b = append(b, '(', '&')
	for _, sub := range *f {
		if sub != nil {
			var err error
			b, err = sub.AppendText(b)
			if err != nil {
				return nil, err
			}
		}
	}
	return append(b, ')'), nil
}

// AppendText implements [encoding.TextAppender].
func (f *Or) AppendText(b []byte) ([]byte, error) {
	if f == nil {
		return b, nil
	}
	b = append(b, '(', '|')
	for _, sub := range *f {
		if sub != nil {
			var err error
			b, err = sub.AppendText(b)
			if err != nil {
				return nil, err
			}
		}
	}
	return append(b, ')'), nil
}

// AppendText implements [encoding.TextAppender].
func (f *Not) AppendText(b []byte) ([]byte, error) {
	if f == nil {
		return b, nil
	}
	b = append(b, '(', '!')
	if f.Filter != nil {
		var err error
		b, err = f.Filter.AppendText(b)
		if err != nil {
			return nil, err
		}
	}
	return append(b, ')'), nil
}

// AppendText implements [encoding.TextAppender].
func (f *Equal) AppendText(b []byte) ([]byte, error) {
	if f == nil {
		return b, nil
	}
	return appendSimple(b, f.Attribute, "=", f.Value), nil
}

// AppendText implements [encoding.TextAppender].
func (f *Substrings) AppendText(b []byte) ([]byte, error) {
	if f == nil {
		return b, nil
	}
	b = append(b, '(')
	b = append(b, f.Attribute...)
	b = append(b, '=')
	if f.Initial != nil {
		b = appendAssertionValue(b, f.Initial)
	}
	b = append(b, '*')
	for _, a := range f.Any {
		b = appendAssertionValue(b, a)
		b = append(b, '*')
	}
	if f.Final != nil {
		b = appendAssertionValue(b, f.Final)
	}
	return append(b, ')'), nil
}

// AppendText implements [encoding.TextAppender].
func (f *GreaterOrEqual) AppendText(b []byte) ([]byte, error) {
	if f == nil {
		return b, nil
	}
	return appendSimple(b, f.Attribute, ">=", f.Value), nil
}

// AppendText implements [encoding.TextAppender].
func (f *LessOrEqual) AppendText(b []byte) ([]byte, error) {
	if f == nil {
		return b, nil
	}
	return appendSimple(b, f.Attribute, "<=", f.Value), nil
}

// AppendText implements [encoding.TextAppender].
func (f *Present) AppendText(b []byte) ([]byte, error) {
	if f == nil {
		return b, nil
	}
	b = append(b, '(')
	b = append(b, f.Attribute...)
	return append(b, '=', '*', ')'), nil
}

// AppendText implements [encoding.TextAppender].
func (f *ApproxMatch) AppendText(b []byte) ([]byte, error) {
	if f == nil {
		return b, nil
	}
	return appendSimple(b, f.Attribute, "~=", f.Value), nil
}

// AppendText implements [encoding.TextAppender].
func (f *ExtensibleMatch) AppendText(b []byte) ([]byte, error) {
	if f == nil {
		return b, nil
	}
	b = append(b, '(')
	b = append(b, f.Attribute...)
	if f.DNAttributes {
		b = append(b, ":dn"...)
	}
	if f.MatchingRule != "" {
		b = append(b, ':')
		b = append(b, f.MatchingRule...)
	}
	b = append(b, ':', '=')
	b = appendAssertionValue(b, f.Value)
	return append(b, ')'), nil
}

// appendSimple appends a simple attribute/operator/value filter to b.
func appendSimple(b []byte, attr, op string, val []byte) []byte {
	b = append(b, '(')
	b = append(b, attr...)
	b = append(b, op...)
	b = appendAssertionValue(b, val)
	return append(b, ')')
}

// appendAssertionValue appends val with RFC 4515, section 3 hex escaping for
// NUL, '(', ')', '*', '\', and any non-UTF-8 byte above 0x7F.
func appendAssertionValue(b []byte, val []byte) []byte {
	const upperHex = "0123456789ABCDEF"

	b = slices.Grow(b, len(val))
	for i, r := range string(val) {
		switch {
		case r == 0x00 || r == '(' || r == ')' || r == '*' || r == '\\':
			c := byte(r)
			b = append(b, '\\', upperHex[c>>4], upperHex[c&0x0F])
		case r == utf8.RuneError && !bytes.HasPrefix(val[i:], []byte("\uFFFD")):
			c := val[i]
			b = append(b, '\\', upperHex[c>>4], upperHex[c&0x0F])
		default:
			b = utf8.AppendRune(b, r)
		}
	}
	return b
}
