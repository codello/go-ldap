package ldap_test

import (
	"errors"
	"reflect"
	"testing"

	"codello.dev/ldap"
)

func TestResultCode_String(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		code ldap.ResultCode
		want string
	}{
		"Success":         {ldap.ResultSuccess, "success"},
		"NoSuchObject":    {ldap.ResultNoSuchObject, "noSuchObject"},
		"Other":           {ldap.ResultOther, "other"},
		"Canceled":        {ldap.ResultCanceled, "canceled"},
		"NoSuchOperation": {ldap.ResultNoSuchOperation, "noSuchOperation"},
		"TooLate":         {ldap.ResultTooLate, "tooLate"},
		"CannotCancel":    {ldap.ResultCannotCancel, "cannotCancel"},
		"Gap":             {ldap.ResultCode(9), "ResultCode(9)"},
		"Unknown":         {ldap.ResultCode(99), "ResultCode(99)"},
		"Negative":        {ldap.ResultCode(-1), "ResultCode(-1)"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tc.code.String(); got != tc.want {
				t.Errorf("String() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestErrorf(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		code   ldap.ResultCode
		format string
		args   []any
		want   ldap.Result
	}{
		"Formatted": {
			code:   ldap.ResultInvalidCredentials,
			format: "bad password for %s",
			args:   []any{"alice"},
			want: ldap.Result{
				Code:              ldap.ResultInvalidCredentials,
				DiagnosticMessage: "bad password for alice",
			},
		},
		"Plain": {
			code:   ldap.ResultNoSuchObject,
			format: "missing",
			want: ldap.Result{
				Code:              ldap.ResultNoSuchObject,
				DiagnosticMessage: "missing",
			},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := ldap.Errorf(tc.code, tc.format, tc.args...)
			ldapErr, ok := errors.AsType[*ldap.Error](err)
			if !ok {
				t.Fatalf("Errorf() returned %T, want *ldap.Error", err)
			}
			if !reflect.DeepEqual(ldapErr.Result, tc.want) {
				t.Errorf("Result = %+v, want %+v", ldapErr.Result, tc.want)
			}
		})
	}
}
