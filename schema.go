package ldap

import (
	"math"

	"codello.dev/asn1"
	"codello.dev/ldap/filter"
)

// ldapStringSchema is the ASN.1 schema of an LDAPString.
var ldapStringSchema = &asn1.Schema{Name: "LDAPString", Builtin: asn1.BuiltinOctetString}

// operationAlts defines the ASN.1 CHOICE alternatives for [Operation].
type operationAlts struct {
	asn1.Choice
	BindRequest           *BindRequest
	BindResponse          *BindResponse
	UnbindRequest         *UnbindRequest
	SearchRequest         *SearchRequest
	SearchResultEntry     *SearchResultEntry
	SearchResultDone      *SearchResultDone
	SearchResultReference *SearchResultReference
	ModifyRequest         *ModifyRequest
	ModifyResponse        *ModifyResponse
	AddRequest            *AddRequest
	AddResponse           *AddResponse
	DelRequest            *DelRequest
	DelResponse           *DelResponse
	ModifyDNRequest       *ModifyDNRequest
	ModifyDNResponse      *ModifyDNResponse
	CompareRequest        *CompareRequest
	CompareResponse       *CompareResponse
	AbandonRequest        *AbandonRequest
	ExtendedRequest       *ExtendedRequest
	ExtendedResponse      *ExtendedResponse
	asn1.Extensible
	IntermediateResponse *IntermediateResponse
}

// authenticationAlts defines the ASN.1 CHOICE alternatives for
// [AuthenticationChoice].
type authenticationAlts struct {
	asn1.Choice
	Simple *SimpleAuth      `asn1:"tag:0"`
	SASL   *SASLCredentials `asn1:"tag:3"`
	asn1.Extensible
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (Message) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:    "LDAPMessage",
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "messageID", Schema: asn1.ComponentSchema[MessageID]()},
			{Name: "protocolOp", Schema: asn1.ComponentSchema[Operation]()},
			{
				Name:     "controls",
				Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 0}},
				Schema: &asn1.Schema{
					Name:    "Controls",
					Builtin: asn1.BuiltinSequenceOf,
					Elem: &asn1.Component{
						Name:   "control",
						Schema: asn1.ComponentSchema[Control](),
					},
				},
				Optional: true,
			},
		},
		Extensible: true,
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (MessageID) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:    "MessageID",
		Builtin: asn1.BuiltinInteger,
		Constraints: &asn1.Constraints{
			Value: asn1.Bounds{Lower: 0, Upper: math.MaxInt32},
		},
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (DN) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{Name: "LDAPDN", Builtin: asn1.BuiltinOctetString}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (RDN) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{Name: "RelativeLDAPDN", Builtin: asn1.BuiltinOctetString}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (OID) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{Name: "LDAPOID", Builtin: asn1.BuiltinOctetString}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (URI) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{Name: "URI", Builtin: asn1.BuiltinOctetString}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (Control) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:    "Control",
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "controlType", Schema: asn1.ComponentSchema[OID]()},
			{Name: "criticality", Schema: asn1.ComponentSchema[bool](), Default: false},
			{Name: "controlValue", Schema: asn1.ComponentSchema[[]byte](), Optional: true},
		},
		Extensible: true,
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (PartialAttribute) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:    "PartialAttribute",
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "type", Schema: ldapStringSchema},
			{
				Name: "vals",
				Schema: &asn1.Schema{
					Builtin: asn1.BuiltinSetOf,
					Elem: &asn1.Component{
						Name:   "value",
						Schema: asn1.ComponentSchema[[]byte](),
					},
				},
			},
		},
		Extensible: true,
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (Attribute) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:    "Attribute",
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "type", Schema: ldapStringSchema},
			{
				Name: "vals",
				Schema: &asn1.Schema{
					Builtin: asn1.BuiltinSetOf,
					Constraints: &asn1.Constraints{
						Size: asn1.Bounds{Lower: 1},
					},
					Elem: &asn1.Component{
						Name:   "value",
						Schema: asn1.ComponentSchema[[]byte](),
					},
				},
			},
		},
		Extensible: true,
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (AttributeValueAssertion) ASN1Schema() *asn1.Schema {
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
func (ResultCode) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin:    asn1.BuiltinEnumerated,
		Extensible: true,
		NamedNumbers: asn1.NamedNumbers(
			ResultSuccess,
			ResultOperationsError,
			ResultProtocolError,
			ResultTimeLimitExceeded,
			ResultSizeLimitExceeded,
			ResultCompareFalse,
			ResultCompareTrue,
			ResultAuthMethodNotSupported,
			ResultStrongerAuthRequired,
			ResultReferral,
			ResultAdminLimitExceeded,
			ResultUnavailableCriticalExtension,
			ResultConfidentialityRequired,
			ResultSASLBindInProgress,
			ResultNoSuchAttribute,
			ResultUndefinedAttributeType,
			ResultInappropriateMatching,
			ResultConstraintViolation,
			ResultAttributeOrValueExists,
			ResultInvalidAttributeSyntax,
			ResultNoSuchObject,
			ResultAliasProblem,
			ResultInvalidDNSyntax,
			ResultAliasDereferencingProblem,
			ResultInappropriateAuthentication,
			ResultInvalidCredentials,
			ResultInsufficientAccessRights,
			ResultBusy,
			ResultUnavailable,
			ResultUnwillingToPerform,
			ResultLoopDetect,
			ResultNamingViolation,
			ResultObjectClassViolation,
			ResultNotAllowedOnNonLeaf,
			ResultNotAllowedOnRDN,
			ResultEntryAlreadyExists,
			ResultObjectClassModsProhibited,
			ResultAffectsMultipleDSAs,
			ResultOther,
		),
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (Result) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:    "LDAPResult",
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "resultCode", Schema: asn1.ComponentSchema[ResultCode]()},
			{Name: "matchedDN", Schema: asn1.ComponentSchema[DN]()},
			{Name: "diagnosticMessage", Schema: ldapStringSchema},
			{
				Name:     "referral",
				Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 3}},
				Schema: &asn1.Schema{
					Name:    "Referral",
					Builtin: asn1.BuiltinSequenceOf,
					Constraints: &asn1.Constraints{
						Size: asn1.Bounds{Lower: 1},
					},
					Elem: &asn1.Component{
						Name:   "uri",
						Schema: asn1.ComponentSchema[URI](),
					},
				},
				Optional: true,
			},
		},
		Extensible: true,
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*BindRequest) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:     "BindRequest",
		Builtin:  asn1.BuiltinSequence,
		Taggings: []asn1.Tagging{{Tag: asn1.ClassApplication | 0}},
		Components: []asn1.Component{
			{
				Name:   "version",
				Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger},
				Constraints: &asn1.Constraints{
					Value: asn1.Bounds{Lower: 1, Upper: 127},
				},
			},
			{Name: "name", Schema: asn1.ComponentSchema[DN]()},
			{Name: "authentication", Schema: asn1.ComponentSchema[AuthenticationChoice]()},
		},
		Extensible: true,
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*SimpleAuth) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:    "SimpleAuth",
		Builtin: asn1.BuiltinOctetString,
	}
}

// ASN1Value implements [asn1.Valuer].
func (a *SimpleAuth) ASN1Value() (any, error) { return &a.Password, nil }

// SetASN1Value implements [asn1.ValueSetter].
func (a *SimpleAuth) SetASN1Value(decode func(any) error) error { return decode(&a.Password) }

// ASN1Schema implements [asn1.SchemaDefiner].
func (*SASLCredentials) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:    "SaslCredentials",
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "mechanism", Schema: ldapStringSchema},
			{Name: "credentials", Schema: asn1.ComponentSchema[[]byte](), Optional: true},
		},
		Extensible: true,
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*BindResponse) ASN1Schema() *asn1.Schema {
	s := Result{}.ASN1Schema()
	s.Name = "BindResponse"
	s.Taggings = []asn1.Tagging{{Tag: asn1.ClassApplication | 1}}
	s.Components = append(s.Components, asn1.Component{
		Name:     "serverSaslCreds",
		Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 7}},
		Schema:   asn1.ComponentSchema[[]byte](),
		Optional: true,
	})
	return s
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*UnbindRequest) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:     "UnbindRequest",
		Builtin:  asn1.BuiltinNull,
		Taggings: []asn1.Tagging{{Tag: asn1.ClassApplication | 2}},
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (SearchScope) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin:    asn1.BuiltinEnumerated,
		Extensible: true,
		NamedNumbers: asn1.NamedNumbers(
			ScopeBaseObject,
			ScopeSingleLevel,
			ScopeWholeSubtree,
		),
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (DerefAliases) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin:    asn1.BuiltinEnumerated,
		Extensible: true,
		NamedNumbers: asn1.NamedNumbers(
			DerefNever,
			DerefInSearching,
			DerefFindingBaseObj,
			DerefAlways,
		),
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*SearchRequest) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:     "SearchRequest",
		Builtin:  asn1.BuiltinSequence,
		Taggings: []asn1.Tagging{{Tag: asn1.ClassApplication | 3}},
		Components: []asn1.Component{
			{Name: "baseObject", Schema: asn1.ComponentSchema[DN]()},
			{Name: "scope", Schema: asn1.ComponentSchema[SearchScope]()},
			{Name: "derefAliases", Schema: asn1.ComponentSchema[DerefAliases]()},
			{
				Name:   "sizeLimit",
				Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger},
				Constraints: &asn1.Constraints{
					Value: asn1.Bounds{Lower: 0, Upper: math.MaxInt32},
				},
			},
			{
				Name:   "timeLimit",
				Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger},
				Constraints: &asn1.Constraints{
					Value: asn1.Bounds{Lower: 0, Upper: math.MaxInt32},
				},
			},
			{Name: "typesOnly", Schema: asn1.ComponentSchema[bool]()},
			{Name: "filter", Schema: asn1.ComponentSchema[filter.Filter]()},
			{
				Name: "attributes",
				Schema: &asn1.Schema{
					Name:    "AttributeSelection",
					Builtin: asn1.BuiltinSequenceOf,
					Elem: &asn1.Component{
						Name:   "selector",
						Schema: ldapStringSchema,
					},
				},
			},
		},
		Extensible: true,
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*SearchResultEntry) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:     "SearchResultEntry",
		Builtin:  asn1.BuiltinSequence,
		Taggings: []asn1.Tagging{{Tag: asn1.ClassApplication | 4}},
		Components: []asn1.Component{
			{Name: "objectName", Schema: asn1.ComponentSchema[DN]()},
			{
				Name: "attributes",
				Schema: &asn1.Schema{
					Name:    "PartialAttributeList",
					Builtin: asn1.BuiltinSequenceOf,
					Elem: &asn1.Component{
						Name:   "partialAttribute",
						Schema: asn1.ComponentSchema[PartialAttribute](),
					},
				},
			},
		},
		Extensible: true,
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*SearchResultDone) ASN1Schema() *asn1.Schema {
	s := Result{}.ASN1Schema()
	s.Name = "SearchResultDone"
	s.Taggings = []asn1.Tagging{{Tag: asn1.ClassApplication | 5}}
	return s
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*SearchResultReference) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:     "SearchResultReference",
		Builtin:  asn1.BuiltinSequenceOf,
		Taggings: []asn1.Tagging{{Tag: asn1.ClassApplication | 19}},
		Constraints: &asn1.Constraints{
			Size: asn1.Bounds{Lower: 1},
		},
		Elem: &asn1.Component{
			Name:   "uri",
			Schema: asn1.ComponentSchema[URI](),
		},
	}
}

// ASN1Value implements [asn1.Valuer].
func (r *SearchResultReference) ASN1Value() (any, error) { return &r.URIs, nil }

// SetASN1Value implements [asn1.ValueSetter].
func (r *SearchResultReference) SetASN1Value(decode func(any) error) error { return decode(&r.URIs) }

// ASN1Schema implements [asn1.SchemaDefiner].
func (ModifyOperation) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin:    asn1.BuiltinEnumerated,
		Extensible: true,
		NamedNumbers: asn1.NamedNumbers(
			ModifyAdd,
			ModifyDelete,
			ModifyReplace,
		),
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (ModifyChange) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "operation", Schema: asn1.ComponentSchema[ModifyOperation]()},
			{Name: "modification", Schema: asn1.ComponentSchema[PartialAttribute]()},
		},
		Extensible: true,
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*ModifyRequest) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:     "ModifyRequest",
		Builtin:  asn1.BuiltinSequence,
		Taggings: []asn1.Tagging{{Tag: asn1.ClassApplication | 6}},
		Components: []asn1.Component{
			{Name: "object", Schema: asn1.ComponentSchema[DN]()},
			{
				Name: "changes",
				Schema: &asn1.Schema{
					Builtin: asn1.BuiltinSequenceOf,
					Elem: &asn1.Component{
						Name:   "change",
						Schema: asn1.ComponentSchema[ModifyChange](),
					},
				},
			},
		},
		Extensible: true,
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*ModifyResponse) ASN1Schema() *asn1.Schema {
	s := Result{}.ASN1Schema()
	s.Name = "ModifyResponse"
	s.Taggings = []asn1.Tagging{{Tag: asn1.ClassApplication | 7}}
	return s
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*AddRequest) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:     "AddRequest",
		Builtin:  asn1.BuiltinSequence,
		Taggings: []asn1.Tagging{{Tag: asn1.ClassApplication | 8}},
		Components: []asn1.Component{
			{Name: "entry", Schema: asn1.ComponentSchema[DN]()},
			{
				Name: "attributes",
				Schema: &asn1.Schema{
					Name:    "AttributeList",
					Builtin: asn1.BuiltinSequenceOf,
					Elem: &asn1.Component{
						Name:   "attribute",
						Schema: asn1.ComponentSchema[Attribute](),
					},
				},
			},
		},
		Extensible: true,
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*AddResponse) ASN1Schema() *asn1.Schema {
	s := Result{}.ASN1Schema()
	s.Name = "AddResponse"
	s.Taggings = []asn1.Tagging{{Tag: asn1.ClassApplication | 9}}
	return s
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*DelRequest) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:     "DelRequest",
		Builtin:  asn1.BuiltinOctetString,
		Taggings: []asn1.Tagging{{Tag: asn1.ClassApplication | 10}},
	}
}

// ASN1Value implements [asn1.Valuer].
func (r *DelRequest) ASN1Value() (any, error) { return &r.Entry, nil }

// SetASN1Value implements [asn1.ValueSetter].
func (r *DelRequest) SetASN1Value(decode func(any) error) error { return decode(&r.Entry) }

// ASN1Schema implements [asn1.SchemaDefiner].
func (*DelResponse) ASN1Schema() *asn1.Schema {
	s := Result{}.ASN1Schema()
	s.Name = "DelResponse"
	s.Taggings = []asn1.Tagging{{Tag: asn1.ClassApplication | 11}}
	return s
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*ModifyDNRequest) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:     "ModifyDNRequest",
		Builtin:  asn1.BuiltinSequence,
		Taggings: []asn1.Tagging{{Tag: asn1.ClassApplication | 12}},
		Components: []asn1.Component{
			{Name: "entry", Schema: asn1.ComponentSchema[DN]()},
			{Name: "newrdn", Schema: asn1.ComponentSchema[RDN]()},
			{Name: "deleteoldrdn", Schema: asn1.ComponentSchema[bool]()},
			{
				Name:     "newSuperior",
				Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 0}},
				Schema:   asn1.ComponentSchema[DN](),
				Optional: true,
			},
		},
		Extensible: true,
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*ModifyDNResponse) ASN1Schema() *asn1.Schema {
	s := Result{}.ASN1Schema()
	s.Name = "ModifyDNResponse"
	s.Taggings = []asn1.Tagging{{Tag: asn1.ClassApplication | 13}}
	return s
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*CompareRequest) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:     "CompareRequest",
		Builtin:  asn1.BuiltinSequence,
		Taggings: []asn1.Tagging{{Tag: asn1.ClassApplication | 14}},
		Components: []asn1.Component{
			{Name: "entry", Schema: asn1.ComponentSchema[DN]()},
			{Name: "ava", Schema: asn1.ComponentSchema[AttributeValueAssertion]()},
		},
		Extensible: true,
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*CompareResponse) ASN1Schema() *asn1.Schema {
	s := Result{}.ASN1Schema()
	s.Name = "CompareResponse"
	s.Taggings = []asn1.Tagging{{Tag: asn1.ClassApplication | 15}}
	return s
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*AbandonRequest) ASN1Schema() *asn1.Schema {
	s := MessageID(0).ASN1Schema()
	s.Name = "AbandonRequest"
	s.Taggings = []asn1.Tagging{{Tag: asn1.ClassApplication | 16}}
	return s
}

// ASN1Value implements [asn1.Valuer].
func (r *AbandonRequest) ASN1Value() (any, error) { return &r.MessageID, nil }

// SetASN1Value implements [asn1.ValueSetter].
func (r *AbandonRequest) SetASN1Value(decode func(any) error) error { return decode(&r.MessageID) }

// ASN1Schema implements [asn1.SchemaDefiner].
func (*ExtendedRequest) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:     "ExtendedRequest",
		Builtin:  asn1.BuiltinSequence,
		Taggings: []asn1.Tagging{{Tag: asn1.ClassApplication | 23}},
		Components: []asn1.Component{
			{Name: "requestName", Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 0}}, Schema: asn1.ComponentSchema[OID]()},
			{Name: "requestValue", Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 1}}, Schema: asn1.ComponentSchema[[]byte](), Optional: true},
		},
		Extensible: true,
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*ExtendedResponse) ASN1Schema() *asn1.Schema {
	s := Result{}.ASN1Schema()
	s.Name = "ExtendedResponse"
	s.Taggings = []asn1.Tagging{{Tag: asn1.ClassApplication | 24}}
	s.Components = append(s.Components,
		asn1.Component{
			Name:     "responseName",
			Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 10}},
			Schema:   asn1.ComponentSchema[OID](),
			// Empty OID is omitted on encode and decoded when responseName is absent.
			Default: "",
		},
		asn1.Component{
			Name:     "responseValue",
			Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 11}},
			Schema:   asn1.ComponentSchema[[]byte](),
			Optional: true,
		},
	)
	return s
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (*IntermediateResponse) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:     "IntermediateResponse",
		Builtin:  asn1.BuiltinSequence,
		Taggings: []asn1.Tagging{{Tag: asn1.ClassApplication | 25}},
		Components: []asn1.Component{
			{
				Name:     "responseName",
				Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 0}},
				Schema:   asn1.ComponentSchema[OID](),
				// Empty OID is omitted on encode and decoded when responseName is absent.
				Default: "",
			},
			{Name: "responseValue", Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 1}}, Schema: asn1.ComponentSchema[[]byte](), Optional: true},
		},
		Extensible: true,
	}
}
