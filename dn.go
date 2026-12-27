package ldap

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"codello.dev/asn1/ber"
)

// DN is a parsed Distinguished Name (RFC 4514), ordered from the most specific
// (leaf) RDN to the least specific (root) RDN. An empty DN represents the root
// of the directory information tree.
type DN []RDN

// RDN is a Relative Distinguished Name consisting of one or more
// [AttributeTypeAndValue] entries (RFC 4514, section 2.2).
type RDN []AttributeTypeAndValue

// AttributeTypeAndValue is an attribute type and value pair within an [RDN]
// (RFC 4514, section 2.3).
type AttributeTypeAndValue struct {
	// Type is the attribute type, either a descriptor (for example "cn") or a
	// dotted numeric OID (for example "2.5.4.3").
	Type string
	// Value is the unescaped LDAP string representation of the attribute value.
	// Ignored when BER is non-empty.
	Value string
	// BER is the raw BER encoding of an RFC 4514 hexstring (#hexpair)
	// attribute value. When non-empty, it takes precedence over Value.
	BER ber.RawValue
}

// ParseDN parses an RFC 4514 Distinguished Name string. An empty string
// returns an empty [DN] and a nil error.
func ParseDN(s string) (DN, error) {
	if s == "" {
		return nil, nil
	}
	p := dnParser{s: s, kind: "DN"}
	return p.parseDN()
}

// MustParseDN parses s with [ParseDN] and panics if s is not a valid RFC 4514
// Distinguished Name.
func MustParseDN(s string) DN {
	dn, err := ParseDN(s)
	if err != nil {
		panic(err)
	}
	return dn
}

// ValidDN reports whether s is a valid RFC 4514 Distinguished Name.
func ValidDN(s string) bool {
	if s == "" {
		return true
	}
	p := dnParser{s: s, kind: "DN", validate: true}
	return p.validateDN() == nil
}

// ParseRDN parses an RFC 4514 Relative Distinguished Name string.
func ParseRDN(s string) (RDN, error) {
	if s == "" {
		return nil, errors.New("ldap: invalid RDN: empty string")
	}
	p := dnParser{s: s, kind: "RDN"}
	rdn, err := p.parseRDN(nil)
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.s) {
		return nil, p.errByteAt("unexpected", p.s[p.pos], p.pos)
	}
	return rdn, nil
}

// ValidRDN reports whether s is a valid RFC 4514 Relative Distinguished Name.
func ValidRDN(s string) bool {
	if s == "" {
		return false
	}
	p := dnParser{s: s, kind: "RDN", validate: true}
	return p.validateRDN() == nil && p.pos == len(p.s)
}

// String formats d in RFC 4514 string form. Attribute types are written
// unchanged. The output is only a valid RFC 4514 DN when all attribute types
// are valid.
func (d DN) String() string {
	if len(d) == 0 {
		return ""
	}
	var buf [128]byte
	return string(d.appendText(buf[:0]))
}

// AppendText implements [encoding.TextAppender].
func (d DN) AppendText(b []byte) ([]byte, error) {
	return d.appendText(b), nil
}

// MarshalText implements [encoding.TextMarshaler].
func (d DN) MarshalText() ([]byte, error) {
	if len(d) == 0 {
		return []byte{}, nil
	}
	return d.appendText(nil), nil
}

// appendText appends d in RFC 4514 string form to b.
func (d DN) appendText(b []byte) []byte {
	for i, rdn := range d {
		if i > 0 {
			b = append(b, ',')
		}
		b = rdn.appendText(b)
	}
	return b
}

// UnmarshalText implements [encoding.TextUnmarshaler].
func (d *DN) UnmarshalText(text []byte) error {
	parsed, err := ParseDN(string(text))
	if err != nil {
		return err
	}
	*d = parsed
	return nil
}

// Parent returns the parent of d by dropping its leftmost RDN. It returns
// an empty [DN] and true when d has one RDN, and an empty [DN] and false when
// d is empty. The returned DN shares backing memory with d.
func (d DN) Parent() (DN, bool) {
	switch len(d) {
	case 0:
		return nil, false
	case 1:
		return nil, true
	default:
		return d[1:], true
	}
}

// Child returns a new [DN] with rdn prepended as the leftmost RDN of d.
// The returned DN shares the underlying [RDN] slices with d and rdn.
func (d DN) Child(rdn RDN) DN {
	out := make(DN, 1+len(d))
	out[0] = rdn
	copy(out[1:], d)
	return out
}

// Equal reports whether d and other have the same RDNs in order, comparing
// entries with [AttributeTypeAndValue.Equal] and ignoring order within
// multi-valued RDNs.
func (d DN) Equal(other DN) bool {
	return d.EqualFunc(other, AttributeTypeAndValue.Equal)
}

// EqualFunc reports whether d and other have the same RDNs in order, comparing
// entries with eq and ignoring order within multi-valued RDNs.
func (d DN) EqualFunc(other DN, eq func(a, b AttributeTypeAndValue) bool) bool {
	if len(d) != len(other) {
		return false
	}
	for i := range d {
		if !d[i].EqualFunc(other[i], eq) {
			return false
		}
	}
	return true
}

// HasSuffix reports whether d ends with base, using the same comparison rules
// as [DN.Equal]. Every DN has the empty DN as a suffix.
func (d DN) HasSuffix(base DN) bool {
	_, ok := d.CutSuffix(base)
	return ok
}

// HasSuffixFunc reports whether d ends with base, using [DN.EqualFunc] with eq.
// Every DN has the empty DN as a suffix.
func (d DN) HasSuffixFunc(base DN, eq func(a, b AttributeTypeAndValue) bool) bool {
	_, ok := d.CutSuffixFunc(base, eq)
	return ok
}

// CutSuffix removes base from the end of d if d ends with base, using the same
// comparison rules as [DN.Equal]. If base matches, it returns the remaining
// leading RDNs (empty if d equals base) and true.
// The returned DN shares backing memory with d.
func (d DN) CutSuffix(base DN) (DN, bool) {
	return d.CutSuffixFunc(base, AttributeTypeAndValue.Equal)
}

// CutSuffixFunc removes base from the end of d if d ends with base, using
// [DN.EqualFunc] with eq. If base matches, it returns the remaining leading
// RDNs (empty if d equals base) and true.
// The returned DN shares backing memory with d.
func (d DN) CutSuffixFunc(base DN, eq func(a, b AttributeTypeAndValue) bool) (DN, bool) {
	if len(d) < len(base) {
		return nil, false
	}
	split := len(d) - len(base)
	if !d[split:].EqualFunc(base, eq) {
		return nil, false
	}
	if split == 0 {
		return nil, true
	}
	return d[:split:split], true
}

// Normalize returns a syntax-normalized copy of d with ASCII attribute types
// lowercased and entries within each multi-valued RDN sorted canonically.
//
// Note that this normalization is not schema-aware and will not resolve aliases
// or apply attribute-specific normalization rules.
func (d DN) Normalize() DN {
	if len(d) == 0 {
		return nil
	}
	out := make(DN, len(d))
	for i, rdn := range d {
		out[i] = rdn.Normalize()
	}
	return out
}

// String formats r in RFC 4514 string form.
func (r RDN) String() string {
	if len(r) == 0 {
		return ""
	}
	var buf [64]byte
	return string(r.appendText(buf[:0]))
}

// AppendText implements [encoding.TextAppender].
func (r RDN) AppendText(b []byte) ([]byte, error) {
	return r.appendText(b), nil
}

// MarshalText implements [encoding.TextMarshaler].
func (r RDN) MarshalText() ([]byte, error) {
	if len(r) == 0 {
		return []byte{}, nil
	}
	return r.appendText(nil), nil
}

// appendText appends r in RFC 4514 string form to b.
func (r RDN) appendText(b []byte) []byte {
	for i, atv := range r {
		if i > 0 {
			b = append(b, '+')
		}
		b = atv.appendText(b)
	}
	return b
}

// UnmarshalText implements [encoding.TextUnmarshaler].
func (r *RDN) UnmarshalText(text []byte) error {
	parsed, err := ParseRDN(string(text))
	if err != nil {
		return err
	}
	*r = parsed
	return nil
}

// Equal reports whether r and other contain the same multiset of entries,
// comparing each entry with [AttributeTypeAndValue.Equal].
func (r RDN) Equal(other RDN) bool {
	return r.EqualFunc(other, AttributeTypeAndValue.Equal)
}

// EqualFunc reports whether r and other contain the same multiset of entries,
// comparing each entry with eq.
func (r RDN) EqualFunc(other RDN, eq func(a, b AttributeTypeAndValue) bool) bool {
	if len(r) != len(other) {
		return false
	}
	switch len(r) {
	case 0:
		return true
	case 1:
		return eq(r[0], other[0])
	}

	if len(other) <= 64 {
		var matched uint64
	next:
		for _, a := range r {
			for j, b := range other {
				if matched&(1<<j) == 0 && eq(a, b) {
					matched |= 1 << j
					continue next
				}
			}
			return false
		}
		return true
	}

	matched := make([]bool, len(other))
nextLarge:
	for _, a := range r {
		for j, b := range other {
			if !matched[j] && eq(a, b) {
				matched[j] = true
				continue nextLarge
			}
		}
		return false
	}
	return true
}

// Normalize returns a syntax-normalized copy of r with ASCII attribute types
// lowercased and entries sorted canonically.
//
// Note that this normalization is not schema-aware and will not resolve aliases
// or apply attribute-specific normalization rules.
func (r RDN) Normalize() RDN {
	if len(r) == 0 {
		return nil
	}
	out := make(RDN, len(r))
	for i, a := range r {
		norm := AttributeTypeAndValue{Type: strings.ToLower(a.Type)}
		if len(a.BER) > 0 {
			norm.BER = bytes.Clone(a.BER)
		} else {
			norm.Value = a.Value
		}
		out[i] = norm
	}
	if len(out) <= 1 {
		return out
	}
	slices.SortFunc(out, func(a, b AttributeTypeAndValue) int {
		if c := cmp.Compare(a.Type, b.Type); c != 0 {
			return c
		}
		aBER, bBER := len(a.BER) > 0, len(b.BER) > 0
		if aBER != bBER {
			if !aBER {
				return -1
			}
			return 1
		}
		if aBER {
			return bytes.Compare(a.BER, b.BER)
		}
		return cmp.Compare(a.Value, b.Value)
	})
	return out
}

// String formats a in RFC 4514 string form.
func (a AttributeTypeAndValue) String() string {
	var buf [64]byte
	return string(a.appendText(buf[:0]))
}

// appendText appends a in RFC 4514 string form to b, escaping per RFC 4514,
// section 2.4.
func (a AttributeTypeAndValue) appendText(b []byte) []byte {
	const upperHex = "0123456789ABCDEF"

	if len(a.BER) > 0 {
		b = slices.Grow(b, len(a.Type)+2+2*len(a.BER))
		b = append(b, a.Type...)
		b = append(b, '=', '#')
		for _, c := range a.BER {
			b = append(b, upperHex[c>>4], upperHex[c&0x0F])
		}
		return b
	}

	// common case with no escape sequences
	b = slices.Grow(b, len(a.Type)+1+len(a.Value))
	b = append(b, a.Type...)
	b = append(b, '=')
	val := a.Value
	for i, r := range val {
		switch {
		case r == 0x00:
			b = append(b, '\\', '0', '0')
		case r == '"' || r == '+' || r == ',' || r == ';' || r == '<' || r == '>' || r == '\\':
			b = append(b, '\\', byte(r))
		case r == ' ' && (i == 0 || i == len(val)-1):
			b = append(b, '\\', ' ')
		case r == '#' && i == 0:
			b = append(b, '\\', '#')
		case r == utf8.RuneError && !strings.HasPrefix(val[i:], "\uFFFD"):
			c := val[i]
			b = append(b, '\\', upperHex[c>>4], upperHex[c&0x0F])
		default:
			b = utf8.AppendRune(b, r)
		}
	}
	return b
}

// Equal reports whether a and other have the same attribute type
// (case-insensitive) and value (case-sensitive, or exact BER bytes when
// [AttributeTypeAndValue.BER] is non-empty).
//
// This method does not perform schema-aware normalization (e.g. mapping OIDs
// to attribute types or compare BER encodings with their string counterparts).
func (a AttributeTypeAndValue) Equal(other AttributeTypeAndValue) bool {
	if !strings.EqualFold(a.Type, other.Type) {
		return false
	}
	if len(a.BER) > 0 || len(other.BER) > 0 {
		return bytes.Equal(a.BER, other.BER)
	}
	return a.Value == other.Value
}

// EqualFold reports whether a and other have the same attribute type and value
// under Unicode case folding (or exact BER bytes when
// [AttributeTypeAndValue.BER] is non-empty).
func (a AttributeTypeAndValue) EqualFold(other AttributeTypeAndValue) bool {
	if !strings.EqualFold(a.Type, other.Type) {
		return false
	}
	if len(a.BER) > 0 || len(other.BER) > 0 {
		return bytes.Equal(a.BER, other.BER)
	}
	return strings.EqualFold(a.Value, other.Value)
}

// errInvalidDN is a sentinel returned during validation to avoid allocating
// formatted error messages.
var errInvalidDN = errors.New("ldap: invalid DN")

// dnParser parses or validates an RFC 4514 DN or RDN string.
type dnParser struct {
	s        string
	pos      int
	kind     string
	validate bool
}

// errAt formats a syntax error with an offset, or returns errInvalidDN when
// validating.
func (p *dnParser) errAt(msg string, pos int) error {
	if p.validate {
		return errInvalidDN
	}
	return fmt.Errorf("ldap: invalid %s: %s at offset %d", p.kind, msg, pos)
}

// errByteAt formats a syntax error with a byte and offset, or returns
// errInvalidDN when validating.
func (p *dnParser) errByteAt(msg string, c byte, pos int) error {
	if p.validate {
		return errInvalidDN
	}
	return fmt.Errorf("ldap: invalid %s: %s %q at offset %d", p.kind, msg, c, pos)
}

// parseDN parses a non-empty DN string into a slice of RDNs.
func (p *dnParser) parseDN() (DN, error) {
	rdnCap := min(1+strings.Count(p.s, ","), 16)
	atvCap := min(rdnCap+strings.Count(p.s, "+"), 16)
	rdns := make(DN, 0, rdnCap)
	atvs := make([]AttributeTypeAndValue, 0, atvCap)

	for {
		start := len(atvs)
		var err error
		atvs, err = p.parseRDN(atvs)
		if err != nil {
			return nil, err
		}
		rdns = append(rdns, atvs[start:len(atvs):len(atvs)])

		if p.pos == len(p.s) {
			return rdns, nil
		}
		// parseRDN only stops at ',' or end of string.
		p.pos++
		if p.pos == len(p.s) {
			return nil, errors.New("ldap: invalid DN: trailing comma")
		}
	}
}

// validateDN validates a non-empty DN string without allocating.
func (p *dnParser) validateDN() error {
	for {
		if err := p.validateRDN(); err != nil {
			return err
		}
		if p.pos == len(p.s) {
			return nil
		}
		// validateRDN only stops at ',' or end of string.
		p.pos++
		if p.pos == len(p.s) {
			return errInvalidDN
		}
	}
}

// parseRDN parses a single RDN, appending its entries to dst.
func (p *dnParser) parseRDN(dst []AttributeTypeAndValue) ([]AttributeTypeAndValue, error) {
	for {
		atv, err := p.parseATV()
		if err != nil {
			return nil, err
		}
		dst = append(dst, atv)

		if p.pos < len(p.s) && p.s[p.pos] == '+' {
			p.pos++
			continue
		}
		return dst, nil
	}
}

// validateRDN validates a single RDN without allocating.
func (p *dnParser) validateRDN() error {
	for {
		if err := p.validateATV(); err != nil {
			return err
		}
		if p.pos < len(p.s) && p.s[p.pos] == '+' {
			p.pos++
			continue
		}
		return nil
	}
}

// parseATV parses a single attributeTypeAndValue.
func (p *dnParser) parseATV() (AttributeTypeAndValue, error) {
	typ, err := p.parseAttributeType()
	if err != nil {
		return AttributeTypeAndValue{}, err
	}
	if p.pos < len(p.s) && p.s[p.pos] == '#' {
		raw, err := p.parseHexValue()
		if err != nil {
			return AttributeTypeAndValue{}, err
		}
		return AttributeTypeAndValue{Type: typ, BER: raw}, nil
	}
	val, err := p.parseStringValue()
	if err != nil {
		return AttributeTypeAndValue{}, err
	}
	return AttributeTypeAndValue{Type: typ, Value: val}, nil
}

// validateATV validates a single attributeTypeAndValue without allocating.
func (p *dnParser) validateATV() error {
	if _, err := p.parseAttributeType(); err != nil {
		return err
	}
	if p.pos < len(p.s) && p.s[p.pos] == '#' {
		_, err := p.parseHexValue()
		return err
	}
	_, err := p.parseStringValue()
	return err
}

// parseAttributeType reads an RFC 4514 attributeType followed by '='.
func (p *dnParser) parseAttributeType() (string, error) {
	typ, _, ok := strings.Cut(p.s[p.pos:], "=")
	if !ok {
		return "", p.errAt("missing '='", p.pos)
	}
	if !isAttributeType(typ) {
		if p.validate {
			return "", errInvalidDN
		}
		return "", fmt.Errorf("ldap: invalid %s: invalid attribute type %q", p.kind, typ)
	}
	p.pos += len(typ) + 1
	return typ, nil
}

// parseHexValue reads an RFC 4514 hexstring (SHARP 1*hexpair).
func (p *dnParser) parseHexValue() (ber.RawValue, error) {
	p.pos++ // consume '#'
	end := len(p.s)
	if i := strings.IndexAny(p.s[p.pos:], ",+"); i >= 0 {
		end = p.pos + i
	}
	n := end - p.pos
	if n == 0 {
		return nil, p.errAt("empty hex value", p.pos)
	}

	var buf ber.RawValue
	if !p.validate && n >= 2 {
		buf = make(ber.RawValue, 0, min(n/2, 64))
	}

	for p.pos < end {
		if p.pos+1 >= end {
			return nil, p.errAt("incomplete hex pair", p.pos)
		}
		b, ok := fromHexPair(p.s[p.pos], p.s[p.pos+1])
		if !ok {
			return nil, p.errAt("invalid hex pair", p.pos)
		}
		if !p.validate {
			buf = append(buf, b)
		}
		p.pos += 2
	}
	return buf, nil
}

// parseStringValue reads an RFC 4514 string attributeValue.
func (p *dnParser) parseStringValue() (string, error) {
	start := p.pos
	var buf strings.Builder
	var lastWasUnescapedSpace bool

	for p.pos < len(p.s) {
		c := p.s[p.pos]
		switch {
		case c == ',' || c == '+':
			goto done
		case c == '\\':
			escPos := p.pos
			b, err := p.parseEscape()
			if err != nil {
				return "", err
			}
			if !p.validate {
				if buf.Len() == 0 {
					buf.Grow(escPos - start + 8)
					buf.WriteString(p.s[start:escPos])
				}
				buf.WriteByte(b)
			}
			lastWasUnescapedSpace = false
		case c >= 0x80:
			r, size := utf8.DecodeRuneInString(p.s[p.pos:])
			if r == utf8.RuneError && size == 1 {
				return "", p.errAt("invalid UTF-8", p.pos)
			}
			if !p.validate && buf.Len() > 0 {
				buf.WriteString(p.s[p.pos : p.pos+size])
			}
			p.pos += size
			lastWasUnescapedSpace = false
		case c == 0x00 || c == '"' || c == ';' || c == '<' || c == '>':
			return "", p.errByteAt("unescaped", c, p.pos)
		case p.pos == start && c == ' ':
			return "", p.errAt("unescaped leading space", p.pos)
		default:
			lastWasUnescapedSpace = c == ' '
			if !p.validate && buf.Len() > 0 {
				buf.WriteByte(c)
			}
			p.pos++
		}
	}

done:
	if lastWasUnescapedSpace {
		return "", p.errAt("unescaped trailing space", p.pos-1)
	}
	if p.validate {
		return "", nil
	}
	if buf.Len() > 0 {
		return buf.String(), nil
	}
	return p.s[start:p.pos], nil
}

// parseEscape reads an RFC 4514 pair starting at p.s[p.pos] == '\\'.
func (p *dnParser) parseEscape() (byte, error) {
	escPos := p.pos
	p.pos++
	if p.pos >= len(p.s) {
		return 0, p.errAt("incomplete escape", escPos)
	}
	esc := p.s[p.pos]
	switch esc {
	case ' ', '"', '#', '+', ',', ';', '<', '=', '>', '\\':
		p.pos++
		return esc, nil
	}
	if p.pos+1 >= len(p.s) {
		return 0, p.errAt("invalid escape", escPos)
	}
	b, ok := fromHexPair(esc, p.s[p.pos+1])
	if !ok {
		return 0, p.errAt("invalid escape", escPos)
	}
	p.pos += 2
	return b, nil
}

// isAttributeType reports whether s matches the RFC 4514 attributeType
// production (descr / numericoid).
func isAttributeType(s string) bool {
	valid, _ := isKeystring(s)
	return valid || OID(s).IsValid()
}

// fromHexPair converts two ASCII hex digits to a byte.
func fromHexPair(hi, lo byte) (byte, bool) {
	h, ok1 := fromHex(hi)
	l, ok2 := fromHex(lo)
	return h<<4 | l, ok1 && ok2
}

// fromHex converts a single ASCII hex digit to its value.
func fromHex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}
