// Package codec 实现 VP/VC 的端到端 SD-JWT 验证逻辑。
// 它依赖 internal/api 的公共类型,不直接被最终用户导入(由根包 vpsdk 委托调用)。
package codec

import (
	"encoding/json"
	"fmt"
	"time"

	"realagent/vp-sdk/internal/api"
	"realagent/vp-sdk/internal/sdjwt"
)

// ve 构造 *api.VerifyError。
func ve(reason api.Reason, stage, field, msg string, cause error) *api.VerifyError {
	return &api.VerifyError{Reason: reason, Stage: stage, Field: field, Message: msg, Cause: cause}
}

// jwtHeader 是 SD-JWT 的 JWT 头部结构。
type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	KID string `json:"kid"`
}

func (h *jwtHeader) check(expectedTyp string) error {
	if h.Alg != "SM2" {
		return fmt.Errorf("alg must be SM2, got %q", h.Alg)
	}
	if h.Typ != expectedTyp {
		return fmt.Errorf("typ must be %s, got %q", expectedTyp, h.Typ)
	}
	if h.KID == "" {
		return fmt.Errorf("kid must be non-empty")
	}
	return nil
}

func decodeHeader(hB64 string) (*jwtHeader, error) {
	raw, err := sdjwt.Base64URLDecode(hB64)
	if err != nil {
		return nil, fmt.Errorf("bad base64url header: %w", err)
	}
	var h jwtHeader
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, fmt.Errorf("bad header JSON: %w", err)
	}
	return &h, nil
}

// optionalTime 把 UNIX 秒转成 *time.Time,0 返回 nil。
func optionalTime(unixSec int64) *time.Time {
	if unixSec == 0 {
		return nil
	}
	t := time.Unix(unixSec, 0)
	return &t
}

// b64URL 把 SM3 摘要的 [32]byte 编码为 base64url 字符串。
func b64URL(sum [32]byte) string {
	return sdjwt.Base64URLEncode(sum[:])
}
