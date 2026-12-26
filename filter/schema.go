package filter

import (
	"errors"

	"codello.dev/asn1"
)

// ldapStringSchema is the ASN.1 schema of an LDAPString.
var ldapStringSchema = &asn1.Schema{Name: "LDAPString", Builtin: asn1.BuiltinOctetString}

// filterAlts defines the ASN.1 CHOICE alternatives for [Filter].
type filterAlts struct {
	asn1.Choice
	And             *And
	Or              *Or
	Not             *Not
	EqualityMatch   *Equal
	Substrings      *Substrings
	GreaterOrEqual  *GreaterOrEqual
	LessOrEqual     *LessOrEqual
	Present         *Present
	ApproxMatch     *ApproxMatch
	ExtensibleMatch *ExtensibleMatch
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (filterAlts) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:    "Filter",
		Builtin: asn1.BuiltinChoice,
		Components: []asn1.Component{
			{Name: "and", Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 0}}, Schema: asn1.ComponentSchema[And]()},
			{Name: "or", Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 1}}, Schema: asn1.ComponentSchema[Or]()},
			{Name: "not", Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 2, Explicit: true}}, Schema: asn1.ComponentSchema[Filter]()},
			{Name: "equalityMatch", Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 3}}, Schema: asn1.ComponentSchema[Equal]()},
			{Name: "substrings", Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 4}}, Schema: asn1.ComponentSchema[Substrings]()},
			{Name: "greaterOrEqual", Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 5}}, Schema: asn1.ComponentSchema[GreaterOrEqual]()},
			{Name: "lessOrEqual", Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 6}}, Schema: asn1.ComponentSchema[LessOrEqual]()},
			{Name: "present", Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 7}}, Schema: ldapStringSchema},
			{Name: "approxMatch", Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 8}}, Schema: asn1.ComponentSchema[ApproxMatch]()},
			{Name: "extensibleMatch", Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 9}}, Schema: asn1.ComponentSchema[ExtensibleMatch]()},
		},
		Extensible: true,
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*And) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin: asn1.BuiltinSetOf,
		Constraints: &asn1.Constraints{
			Size: asn1.Bounds{Lower: 1},
		},
		Elem: &asn1.Component{
			Name:   "filter",
			Schema: asn1.ComponentSchema[Filter](),
		},
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*Or) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin: asn1.BuiltinSetOf,
		Constraints: &asn1.Constraints{
			Size: asn1.Bounds{Lower: 1},
		},
		Elem: &asn1.Component{
			Name:   "filter",
			Schema: asn1.ComponentSchema[Filter](),
		},
	}
}

// ASN1Value implements [asn1.Valuer].
func (f *Not) ASN1Value() (any, error) { return &f.Filter, nil }

// SetASN1Value implements [asn1.ValueSetter].
func (f *Not) SetASN1Value(decode func(any) error) error { return decode(&f.Filter) }

// ASN1Value implements [asn1.Valuer].
func (f *Present) ASN1Value() (any, error) { return &f.Attribute, nil }

// SetASN1Value implements [asn1.ValueSetter].
func (f *Present) SetASN1Value(decode func(any) error) error { return decode(&f.Attribute) }

// ASN1Schema implements [asn1.SchemaDefiner].
func (*Equal) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:    "AttributeValueAssertion",
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "attributeDesc", Schema: ldapStringSchema},
			{Name: "assertionValue", Schema: asn1.ComponentSchema[[]byte]()},
		},
		Extensible: true,
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*GreaterOrEqual) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:    "AttributeValueAssertion",
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "attributeDesc", Schema: ldapStringSchema},
			{Name: "assertionValue", Schema: asn1.ComponentSchema[[]byte]()},
		},
		Extensible: true,
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*LessOrEqual) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:    "AttributeValueAssertion",
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "attributeDesc", Schema: ldapStringSchema},
			{Name: "assertionValue", Schema: asn1.ComponentSchema[[]byte]()},
		},
		Extensible: true,
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*ApproxMatch) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:    "AttributeValueAssertion",
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "attributeDesc", Schema: ldapStringSchema},
			{Name: "assertionValue", Schema: asn1.ComponentSchema[[]byte]()},
		},
		Extensible: true,
	}
}

// substringWire is the wire CHOICE representation of a single element in
// SubstringFilter.substrings.
type substringWire struct {
	asn1.Choice
	Initial []byte
	Any     []byte
	Final   []byte
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (substringWire) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin: asn1.BuiltinChoice,
		Components: []asn1.Component{
			{Name: "initial", Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 0}}, Schema: asn1.ComponentSchema[[]byte]()},
			{Name: "any", Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 1}}, Schema: asn1.ComponentSchema[[]byte]()},
			{Name: "final", Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 2}}, Schema: asn1.ComponentSchema[[]byte]()},
		},
		Extensible: true,
	}
}

// substringsWire is the wire SEQUENCE representation of SubstringFilter.
type substringsWire struct {
	Type       string
	Substrings []substringWire
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*Substrings) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:    "SubstringFilter",
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "type", Schema: ldapStringSchema},
			{
				Name: "substrings",
				Schema: &asn1.Schema{
					Builtin: asn1.BuiltinSequenceOf,
					Constraints: &asn1.Constraints{
						Size: asn1.Bounds{Lower: 1},
					},
					Elem: &asn1.Component{
						Name:   "substring",
						Schema: asn1.ComponentSchema[substringWire](),
					},
				},
			},
		},
		Extensible: true,
	}
}

// ASN1Value implements [asn1.Valuer].
func (f *Substrings) ASN1Value() (any, error) {
	parts := make([]substringWire, 0, len(f.Any)+2)
	if f.Initial != nil {
		parts = append(parts, substringWire{Initial: f.Initial})
	}
	for _, a := range f.Any {
		if a == nil {
			a = []byte{}
		}
		parts = append(parts, substringWire{Any: a})
	}
	if f.Final != nil {
		parts = append(parts, substringWire{Final: f.Final})
	}
	return substringsWire{Type: f.Attribute, Substrings: parts}, nil
}

// SetASN1Value implements [asn1.ValueSetter].
func (f *Substrings) SetASN1Value(decode func(any) error) error {
	var w substringsWire
	if err := decode(&w); err != nil {
		return err
	}
	out := Substrings{Attribute: w.Type}
	anyCount := 0
	for i := range w.Substrings {
		if w.Substrings[i].Any != nil {
			anyCount++
		}
	}
	if anyCount > 0 {
		out.Any = make([][]byte, 0, anyCount)
	}
	for i := range w.Substrings {
		part := &w.Substrings[i]
		switch {
		case part.Initial != nil:
			if i != 0 {
				return errors.New("ldap/filter: initial substring must be first")
			}
			out.Initial = part.Initial
		case part.Any != nil:
			if out.Final != nil {
				return errors.New("ldap/filter: any substring cannot follow final substring")
			}
			out.Any = append(out.Any, part.Any)
		case part.Final != nil:
			if out.Final != nil {
				return errors.New("ldap/filter: duplicate final substring")
			}
			out.Final = part.Final
		}
	}
	*f = out
	return nil
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*ExtensibleMatch) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:    "MatchingRuleAssertion",
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{
				Name:     "matchingRule",
				Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 1}},
				Schema:   ldapStringSchema,
				// Empty matchingRule is omitted on encode and decoded when absent.
				Default: "",
			},
			{
				Name:     "type",
				Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 2}},
				Schema:   ldapStringSchema,
				// Empty attribute type is omitted on encode and decoded when absent.
				Default: "",
			},
			{
				Name:     "matchValue",
				Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 3}},
				Schema:   asn1.ComponentSchema[[]byte](),
			},
			{
				Name:     "dnAttributes",
				Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 4}},
				Schema:   asn1.ComponentSchema[bool](),
				Default:  false,
			},
		},
		Extensible: true,
	}
}

// ASN1Validate implements [asn1.Validator].
func (f *ExtensibleMatch) ASN1Validate() error {
	if f.MatchingRule == "" && f.Attribute == "" {
		return errors.New("ldap/filter: extensibleMatch requires matchingRule or attribute")
	}
	return nil
}
