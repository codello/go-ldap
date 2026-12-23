package ldap

import (
	"math"

	"codello.dev/asn1"
)

// ldapStringSchema is the asn1.Schema of an LDAPString.
var ldapStringSchema = &asn1.Schema{Name: "LDAPString", Builtin: asn1.BuiltinOctetString}

// operationAlts defines the ASN.1 CHOICE alternatives for [Operation].
type operationAlts struct {
	asn1.Choice
	BindRequest      *BindRequest
	BindResponse     *BindResponse
	UnbindRequest    *UnbindRequest
	AbandonRequest   *AbandonRequest
	ExtendedRequest  *ExtendedRequest
	ExtendedResponse *ExtendedResponse
	asn1.Extensible
	IntermediateResponse *IntermediateResponse
}

// authenticationAlts defines the ASN.1 CHOICE alternatives for
// [AuthenticationChoice].
type authenticationAlts struct {
	asn1.Choice
	Simple SimpleAuth       `asn1:"tag:0"`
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
		Name:       "LDAPResult",
		Builtin:    asn1.BuiltinSequence,
		Components: resultComponents(),
		Extensible: true,
	}
}

// resultComponents returns the root ASN.1 components of LDAPResult (RFC 4511,
// section 4.1.9), shared by [Result] and responses with COMPONENTS OF
// LDAPResult.
func resultComponents() []asn1.Component {
	return []asn1.Component{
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
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (BindRequest) ASN1Schema() *asn1.Schema {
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
func (SASLCredentials) ASN1Schema() *asn1.Schema {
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
func (BindResponse) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:     "BindResponse",
		Builtin:  asn1.BuiltinSequence,
		Taggings: []asn1.Tagging{{Tag: asn1.ClassApplication | 1}},
		Components: append(resultComponents(), asn1.Component{
			Name:     "serverSaslCreds",
			Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 7}},
			Schema:   asn1.ComponentSchema[[]byte](),
			Optional: true,
		}),
		Extensible: true,
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (UnbindRequest) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:     "UnbindRequest",
		Builtin:  asn1.BuiltinNull,
		Taggings: []asn1.Tagging{{Tag: asn1.ClassApplication | 2}},
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (AbandonRequest) ASN1Schema() *asn1.Schema {
	s := MessageID(0).ASN1Schema()
	s.Name = "AbandonRequest"
	s.Taggings = []asn1.Tagging{{Tag: asn1.ClassApplication | 16}}
	return s
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (ExtendedRequest) ASN1Schema() *asn1.Schema {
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
func (ExtendedResponse) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Name:     "ExtendedResponse",
		Builtin:  asn1.BuiltinSequence,
		Taggings: []asn1.Tagging{{Tag: asn1.ClassApplication | 24}},
		Components: append(resultComponents(),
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
		),
		Extensible: true,
	}
}

// ASN1Schema implements [asn1.SchemaDefiner].
func (IntermediateResponse) ASN1Schema() *asn1.Schema {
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
