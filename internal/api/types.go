package api

import "time"

// VPVerifyResult 是 VerifyVP 成功后的结构化结果。
type VPVerifyResult struct {
	Holder      string
	Nonce       string
	Aud         string
	IssuedAt    *time.Time
	ExpiresAt   *time.Time
	Disclosures []Disclosure
	InnerVC     *VCVerifyResult
}

// VCVerifyResult 是 VerifyVC 成功后的结构化结果。
type VCVerifyResult struct {
	Issuer            string
	IssuedAt          *time.Time
	ValidFrom         *time.Time
	ValidUntil        *time.Time
	Disclosures       []Disclosure
	CredentialSubject map[string]any
}

// Disclosure 表示一个已解码的 SD-JWT selective disclosure。
type Disclosure struct {
	Salt      string
	ClaimName string
	Value     any
	Digest    string // Base64URL(SM3(disclosure原文))
}
