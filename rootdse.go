package ldap

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"codello.dev/ldap/filter"
)

// IsRootDSESearch reports whether req targets the Root DSE (empty BaseObject
// and [ScopeBaseObject]).
func IsRootDSESearch(req *SearchRequest) bool {
	return req.BaseObject == "" && req.Scope == ScopeBaseObject
}

// RootDSE describes the server capabilities and metadata returned by a Root
// DSE search (RFC 4512, section 5.1).
type RootDSE struct {
	NamingContexts          []DN
	SupportedExtensions     []OID
	SupportedControls       []OID
	SupportedSASLMechanisms []string
	SupportedFeatures       []OID
	SupportedLDAPVersions   []int // defaults to [3] if empty
	AltServers              []URI
	SubschemaSubentry       DN

	// Attributes holds additional user attributes. Attribute types must be
	// distinct. If no "objectClass" attribute is present, "objectClass: top"
	// is included automatically.
	Attributes []PartialAttribute

	// OperationalAttributes holds additional operational attributes (for
	// example, "vendorName" or "vendorVersion"). Attribute types must be
	// distinct and must not duplicate the structured fields above.
	OperationalAttributes []PartialAttribute
}

// ServeSearch answers a Root DSE [SearchRequest]. When called under a [Server]
// with TLS certificates configured and [Server.DisableProtocolDefaults] false,
// [OIDStartTLS] is automatically included in SupportedExtensions.
func (d RootDSE) ServeSearch(ctx context.Context, w SearchWriter, req *SearchRequest) error {
	if entry := d.toSearchResult(ctx, req); entry != nil {
		return w.WriteEntry(entry)
	}
	return nil
}

// RootDSEHandler returns a [Handler] that answers Root DSE searches using fn
// (as in [RootDSE.ServeSearch]) and delegates all other requests to next.
// Critical controls on a Root DSE search are rejected with
// [ResultUnavailableCriticalExtension].
func RootDSEHandler(next Handler, fn func(ctx context.Context) RootDSE) Handler {
	if next == nil {
		panic("ldap: nil handler")
	}
	if fn == nil {
		panic("ldap: nil root DSE function")
	}
	return HandlerFunc(func(ctx context.Context, w ResponseWriter, msg Message) {
		req, ok := msg.Op.(*SearchRequest)
		if !ok || !IsRootDSESearch(req) {
			next.ServeLDAP(ctx, w, msg)
			return
		}
		if err := CheckCriticalControls(msg.Controls); err != nil {
			if ldapErr, ok := errors.AsType[*Error](err); ok {
				_ = w.WriteResponse(&SearchResultDone{Result: ldapErr.Result})
			}
			return
		}
		if entry := fn(ctx).toSearchResult(ctx, req); entry != nil {
			if err := w.WriteResponse(entry); err != nil {
				return
			}
		}
		_ = w.WriteResponse(&SearchResultDone{Code: ResultSuccess})
	})
}

// toSearchResult builds the [SearchResultEntry] for d if req carries the standard
// (objectClass=*) filter, or returns nil otherwise.
func (d RootDSE) toSearchResult(ctx context.Context, req *SearchRequest) *SearchResultEntry {
	p, ok := req.Filter.(*filter.Present)
	if !ok || !strings.EqualFold(p.Attribute, "objectClass") {
		return nil
	}

	var attrs []PartialAttribute
	hasObjectClass := false
	for _, attr := range d.Attributes {
		if len(attr.Values) == 0 {
			continue
		}
		if strings.EqualFold(attr.Type, "objectClass") {
			hasObjectClass = true
		}
		attrs = append(attrs, attr)
	}
	if !hasObjectClass {
		attrs = append([]PartialAttribute{{
			Type:   "objectClass",
			Values: [][]byte{[]byte("top")},
		}}, attrs...)
	}

	versions := d.SupportedLDAPVersions
	if len(versions) == 0 {
		versions = []int{3}
	}
	attrs = appendUniqueAttr(attrs, "supportedLDAPVersion", versions, strconv.Itoa)
	attrs = appendUniqueAttr(attrs, "namingContexts", d.NamingContexts, DN.String)

	exts := d.SupportedExtensions
	if srv := ServerFromContext(ctx); srv != nil && !srv.DisableProtocolDefaults && tlsConfigHasCert(srv.TLSConfig) {
		exts = append(slices.Clone(exts), OIDStartTLS)
	}
	attrs = appendUniqueAttr(attrs, "supportedExtension", exts, func(o OID) string { return string(o) })
	attrs = appendUniqueAttr(attrs, "supportedControl", d.SupportedControls, func(o OID) string { return string(o) })
	attrs = appendUniqueAttr(attrs, "supportedSASLMechanisms", d.SupportedSASLMechanisms, func(s string) string { return s })
	attrs = appendUniqueAttr(attrs, "supportedFeatures", d.SupportedFeatures, func(o OID) string { return string(o) })
	attrs = appendUniqueAttr(attrs, "altServer", d.AltServers, func(u URI) string { return string(u) })
	if len(d.SubschemaSubentry) > 0 {
		attrs = append(attrs, PartialAttribute{
			Type:   "subschemaSubentry",
			Values: [][]byte{[]byte(d.SubschemaSubentry.String())},
		})
	}
	for _, attr := range d.OperationalAttributes {
		if len(attr.Values) > 0 {
			attrs = append(attrs, attr)
		}
	}
	return &SearchResultEntry{Attributes: attrs}
}

// appendUniqueAttr formats items with format, removes duplicate string values,
// and appends a [PartialAttribute] to dst if at least one value is present.
func appendUniqueAttr[T any](dst []PartialAttribute, name string, items []T, format func(T) string) []PartialAttribute {
	if len(items) == 0 {
		return dst
	}
	vals := make([][]byte, 0, len(items))
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		s := format(item)
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		vals = append(vals, []byte(s))
	}
	return append(dst, PartialAttribute{Type: name, Values: vals})
}
