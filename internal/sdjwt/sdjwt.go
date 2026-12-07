// Package sdjwt 提供 SD-JWT 字符串原语:Base64URL 编解码、切分。
package sdjwt

import (
	"encoding/base64"
	"errors"
)

// Base64URLEncode 编码为 base64url,RFC 7515 §2 要求无 padding。
func Base64URLEncode(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

// Base64URLDecode 解码 base64url,容忍输入带或不带 padding。
func Base64URLDecode(s string) ([]byte, error) {
	return base64.URLEncoding.DecodeString(padBase64URL(s))
}

// padBase64URL 把输入补齐到 4 的倍数,使 std URLEncoding 能解码。
func padBase64URL(s string) string {
	if r := len(s) % 4; r != 0 {
		s += "===="[:4-r]
	}
	return s
}

// Split 把 SD-JWT 字符串切分为 JWT 部分 + disclosures 列表。
// 零披露(纯 JWT)合法,此时 disclosures 为 nil。
// 输入可以是 "...~d1~d2" 或 "...~d1~d2~"(结尾 ~ 可选)。
func Split(raw string) (jwt string, disclosures []string, err error) {
	if raw == "" {
		return "", nil, errors.New("empty SD-JWT")
	}
	parts := split(raw, '~')
	// 第一段是 JWT,后续段为 disclosures(结尾可能是空段)
	jwt = parts[0]
	for _, p := range parts[1:] {
		if p == "" {
			continue // 跳过末尾空段
		}
		disclosures = append(disclosures, p)
	}
	return jwt, disclosures, nil
}

// ParseJWT 把 "<h>.<p>.<sig>" 切成 3 段。
func ParseJWT(jwt string) (header, payload, signature string, err error) {
	parts := split(jwt, '.')
	if len(parts) != 3 {
		return "", "", "", errors.New("JWT must have exactly 3 dot-separated parts")
	}
	return parts[0], parts[1], parts[2], nil
}

// split 按字节切分(避免引入 strings.Split 的分配开销,语义等价)。
func split(s string, sep byte) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == sep {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}
