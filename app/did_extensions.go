package app

import "errors"

// This file is the minimal API scaffold for the did-extensions tests. The
// behaviour is deliberately absent: LoadDIDExtensions and JCSBytes return
// "not implemented", NewWithDIDExtensions ignores the configuration, and
// DIDDocument.Extensions is not serialized. The implementation replaces it.

var errDIDExtensionsNotImplemented = errors.New("did extensions: not implemented")

// ExtensionRule is one configured top-level DID document extension.
type ExtensionRule struct {
	Kind               string
	MaxEncodedBytes    int
	MaxArrayItems      int
	Validator          string
	IssuerServiceType  string
	SubjectServiceType string
	MatchAddress       bool
}

// DIDExtensions is the parsed did-extensions.json configuration.
type DIDExtensions struct {
	Version          int
	ActivationHeight int64
	Extensions       map[string]ExtensionRule
}

// LoadDIDExtensions parses the configuration file.
func LoadDIDExtensions(path string) (*DIDExtensions, error) {
	return nil, errDIDExtensionsNotImplemented
}

// Hash returns the canonical configuration hash.
func (c *DIDExtensions) Hash() string { return "" }

// JCSBytes returns the RFC 8785 canonical bytes of v.
func JCSBytes(v any) ([]byte, error) { return nil, errDIDExtensionsNotImplemented }

// NewWithDIDExtensions opens an application with the given configuration.
func NewWithDIDExtensions(dir string, ext *DIDExtensions) (*Application, error) {
	return New(dir)
}
