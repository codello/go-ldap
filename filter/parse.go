package filter

import (
	"errors"
	"fmt"
	"strings"
)

// maxParseDepth caps filter nesting in Parse to prevent stack overflow on
// deeply nested inputs.
const maxParseDepth = 64

// Parse parses an LDAP search filter in RFC 4515 string form.
func Parse(s string) (Filter, error) {
	if s == "" {
		return nil, errors.New("ldap/filter: empty filter")
	}
	p := parser{s: s}
	f, err := p.parseFilter()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.s) {
		return nil, fmt.Errorf("ldap/filter: unexpected %q at offset %d", p.s[p.pos], p.pos)
	}
	return f, nil
}

// parser is a recursive-descent parser for RFC 4515 search filters.
type parser struct {
	s     string
	pos   int
	depth int
}

// parseFilter parses a parenthesized filter production.
func (p *parser) parseFilter() (Filter, error) {
	if p.pos >= len(p.s) || p.s[p.pos] != '(' {
		return nil, fmt.Errorf("ldap/filter: expected '(' at offset %d", p.pos)
	}
	p.depth++
	if p.depth > maxParseDepth {
		return nil, errors.New("ldap/filter: filter nested too deeply")
	}
	defer func() { p.depth-- }()

	p.pos++ // consume '('
	if p.pos >= len(p.s) {
		return nil, fmt.Errorf("ldap/filter: unexpected end of filter at offset %d", p.pos)
	}

	var (
		f   Filter
		err error
	)
	switch p.s[p.pos] {
	case '&':
		p.pos++
		var list []Filter
		list, err = p.parseFilterList()
		if err == nil {
			a := And(list)
			f = &a
		}
	case '|':
		p.pos++
		var list []Filter
		list, err = p.parseFilterList()
		if err == nil {
			o := Or(list)
			f = &o
		}
	case '!':
		p.pos++
		var sub Filter
		sub, err = p.parseFilter()
		if err == nil {
			f = &Not{Filter: sub}
		}
	default:
		f, err = p.parseItem()
	}
	if err != nil {
		return nil, err
	}

	if p.pos >= len(p.s) || p.s[p.pos] != ')' {
		return nil, fmt.Errorf("ldap/filter: expected ')' at offset %d", p.pos)
	}
	p.pos++ // consume ')'
	return f, nil
}

// parseFilterList parses one or more consecutive parenthesized filters.
func (p *parser) parseFilterList() ([]Filter, error) {
	var list []Filter
	for p.pos < len(p.s) && p.s[p.pos] == '(' {
		sub, err := p.parseFilter()
		if err != nil {
			return nil, err
		}
		list = append(list, sub)
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("ldap/filter: empty filter list at offset %d", p.pos)
	}
	return list, nil
}

// parseItem parses a simple, present, substring, or extensible filter item
// (RFC 4515, section 3).
func (p *parser) parseItem() (Filter, error) {
	end := strings.IndexByte(p.s[p.pos:], ')')
	if end < 0 {
		return nil, fmt.Errorf("ldap/filter: expected ')' at offset %d", len(p.s))
	}
	item := p.s[p.pos : p.pos+end]
	lhs, rawVal, ok := strings.Cut(item, "=")
	if !ok {
		return nil, fmt.Errorf("ldap/filter: expected '=' at offset %d", p.pos+end)
	}
	if lhs == "" {
		return nil, fmt.Errorf("ldap/filter: invalid attribute description %q at offset %d", "", p.pos)
	}

	switch op := lhs[len(lhs)-1]; op {
	case ':':
		return p.parseExtensible(lhs[:len(lhs)-1], rawVal)
	case '~', '>', '<':
		attr := lhs[:len(lhs)-1]
		if !isAttributeDescription(attr) {
			return nil, fmt.Errorf("ldap/filter: invalid attribute description %q at offset %d", attr, p.pos)
		}
		p.pos += len(lhs) + 1
		val, err := p.parseAssertionValue(rawVal)
		if err != nil {
			return nil, err
		}
		switch op {
		case '~':
			return &ApproxMatch{Attribute: attr, Value: val}, nil
		case '>':
			return &GreaterOrEqual{Attribute: attr, Value: val}, nil
		default:
			return &LessOrEqual{Attribute: attr, Value: val}, nil
		}
	default:
		if !isAttributeDescription(lhs) {
			return nil, fmt.Errorf("ldap/filter: invalid attribute description %q at offset %d", lhs, p.pos)
		}
		p.pos += len(lhs) + 1
		return p.parseEqualOrSubstring(lhs, rawVal)
	}
}

// parseExtensible parses an extensible match filter from the part before ":="
// and the raw assertion value after it.
func (p *parser) parseExtensible(lhs, rawVal string) (*ExtensibleMatch, error) {
	var attr, rule string
	var dnAttrs bool
	first := true
	for seg := range strings.SplitSeq(lhs, ":") {
		switch {
		case first:
			first = false
			if seg != "" && !isAttributeDescription(seg) {
				return nil, fmt.Errorf("ldap/filter: invalid attribute description %q at offset %d", seg, p.pos)
			}
			attr = seg
			continue
		case !dnAttrs && rule == "" && strings.EqualFold(seg, "dn"):
			dnAttrs = true
		case rule == "" && isOID(seg):
			rule = seg
		default:
			return nil, fmt.Errorf("ldap/filter: invalid matching rule %q", seg)
		}
	}

	if attr == "" && rule == "" {
		return nil, fmt.Errorf("ldap/filter: extensible match requires attribute or matching rule at offset %d", p.pos)
	}
	p.pos += len(lhs) + 2 // skip lhs and ":="
	val, err := p.parseAssertionValue(rawVal)
	if err != nil {
		return nil, err
	}
	return &ExtensibleMatch{
		MatchingRule: rule,
		Attribute:    attr,
		Value:        val,
		DNAttributes: dnAttrs,
	}, nil
}

// parseEqualOrSubstring parses the raw value after "attr=", returning Present,
// Equal, or Substrings.
func (p *parser) parseEqualOrSubstring(attr, raw string) (Filter, error) {
	if raw == "*" {
		p.pos++
		return &Present{Attribute: attr}, nil
	}
	first, rest, hasStar := strings.Cut(raw, "*")
	if !hasStar {
		val, err := p.parseAssertionValue(raw)
		if err != nil {
			return nil, err
		}
		return &Equal{Attribute: attr, Value: val}, nil
	}

	sub := &Substrings{Attribute: attr}
	if first != "" {
		val, err := p.parseAssertionValue(first)
		if err != nil {
			return nil, err
		}
		sub.Initial = val
	}
	p.pos++ // consume '*'
	for {
		part, after, more := strings.Cut(rest, "*")
		val, err := p.parseAssertionValue(part)
		if err != nil {
			return nil, err
		}
		if more {
			sub.Any = append(sub.Any, val)
			p.pos++ // consume '*'
			rest = after
			continue
		}
		if part != "" {
			sub.Final = val
		}
		return sub, nil
	}
}

// parseAssertionValue decodes an RFC 4515 assertionvalue from raw starting at
// p.pos and advances p.pos by len(raw). It rejects unescaped NUL, '(', ')',
// '*', and invalid escapes. Per RFC 4515, section 3, raw non-UTF-8 bytes are
// accepted.
func (p *parser) parseAssertionValue(raw string) ([]byte, error) {
	var buf []byte
	for i := 0; i < len(raw); {
		c := raw[i]
		switch c {
		case 0x00, '(', ')', '*':
			return nil, fmt.Errorf("ldap/filter: unescaped %q at offset %d", c, p.pos+i)
		case '\\':
			if i+2 >= len(raw) {
				return nil, fmt.Errorf("ldap/filter: incomplete escape at offset %d", p.pos+i)
			}
			if buf == nil {
				buf = append(make([]byte, 0, len(raw)), raw[:i]...)
			}
			b, ok := fromHexPair(raw[i+1], raw[i+2])
			if !ok {
				return nil, fmt.Errorf("ldap/filter: invalid escape at offset %d", p.pos+i)
			}
			buf = append(buf, b)
			i += 3
		default:
			if buf != nil {
				buf = append(buf, c)
			}
			i++
		}
	}
	p.pos += len(raw)
	if buf != nil {
		return buf, nil
	}
	if len(raw) == 0 {
		return []byte{}, nil
	}
	return []byte(raw), nil
}

// isAttributeDescription reports whether s matches the RFC 4512, section 2.5
// attributedescription production: oid *( ";" 1*keychar ).
func isAttributeDescription(s string) bool {
	first := true
	for part := range strings.SplitSeq(s, ";") {
		if first {
			if !isOID(part) {
				return false
			}
			first = false
			continue
		}
		if !isOption(part) {
			return false
		}
	}
	return !first
}

// isOID reports whether s matches the RFC 4512 oid production (descr / numericoid).
func isOID(s string) bool {
	return isKeystring(s) || isNumericOID(s)
}

// isKeystring reports whether s matches RFC 4512 keystring: ALPHA *(ALPHA / DIGIT / HYPHEN).
func isKeystring(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		letter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if i == 0 && !letter {
			return false
		}
		if !letter && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// isOption reports whether s matches RFC 4512 option: 1*(ALPHA / DIGIT / HYPHEN).
func isOption(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if !isLetter && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// isNumericOID reports whether s matches RFC 4512 numericoid: number 1*( DOT number ).
func isNumericOID(s string) bool {
	arcs := 0
	for arc := range strings.SplitSeq(s, ".") {
		if arc == "" || (len(arc) > 1 && arc[0] == '0') {
			return false
		}
		for i := range len(arc) {
			if arc[i] < '0' || arc[i] > '9' {
				return false
			}
		}
		arcs++
	}
	return arcs >= 2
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
