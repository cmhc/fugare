// Package pageaction validates the page-action vocabulary, page snapshots, and
// untrusted-data envelope used by the center's AI assistant. It depends only
// on the protocol, audit, apperr, and rulewire packages so the validation
// contract can be tested and reused without the LLM client, tool registry, or
// store. rulewire itself depends only on the standard library and protocol.
package pageaction
