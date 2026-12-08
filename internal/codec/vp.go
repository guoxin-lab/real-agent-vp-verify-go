package codec

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"realagent/vp-sdk/internal/api"
	"realagent/vp-sdk/internal/sdjwt"
	"realagent/vp-sdk/internal/sm2"
	"realagent/vp-sdk/internal/sm3"
)

// vpPayload 是 VP SD-JWT 的 JWT 载荷结构(对齐 SD-JWT VC 规范的真实线格式)。
type vpPayload struct {
	Type    string         `json:"type"`
	Holder  string         `json:"holder"`
	SDAlg   string         `json:"_sd_alg"`
	SD      []string       `json:"_sd"`                 // 顶层 digest(可选)
	VCField []vcFieldEntry `json:"verifiableCredential"` // 每个元素是对象,内含 _sd digest
	Nonce   string         `json:"nonce,omitempty"`
	Aud     string         `json:"aud,omitempty"`
	IAT     int64          `json:"iat,omitempty"`
	EXP     int64          `json:"exp,omitempty"`
}

// vcFieldEntry 是 VP 中 verifiableCredential 数组的元素。
// 真实格式:{"_sd": ["<digest>"], "@context": [...], "type": [...]}
// 仅 _sd 字段参与验证,其余忽略。
type vcFieldEntry struct {
	SD []string `json:"_sd"`
}

// VerifyVP 验证 VP。spec §6 主流程。
//
// 签名验证策略(无 resolver):
//   - VP 签名:JWT header.kid 就是 holder 的未压缩 SM2 公钥 hex,直接使用
//   - 内嵌 VC 签名:使用 issuerPublicKey 参数传入的公钥
func VerifyVP(ctx context.Context, vpSdJwt, issuerPublicKey string, opts []api.Option) (*api.VPVerifyResult, error) {
	if vpSdJwt == "" {
		return nil, ve(api.ReasonInvalidArgument, "vp.verify", "", "empty vpSdJwt", nil)
	}
	if issuerPublicKey == "" {
		return nil, ve(api.ReasonInvalidArgument, "vp.verify", "issuerPublicKey", "empty issuerPublicKey", nil)
	}

	cfg := api.NewConfig(opts)

	jwtStr, disclosures, err := sdjwt.Split(vpSdJwt)
	if err != nil {
		return nil, ve(api.ReasonMalformedJWT, "vp.split", "", err.Error(), err)
	}
	hB64, pB64, sigB64, err := sdjwt.ParseJWT(jwtStr)
	if err != nil {
		return nil, ve(api.ReasonMalformedJWT, "vp.jwt", "", err.Error(), err)
	}

	header, err := decodeHeader(hB64)
	if err != nil {
		return nil, ve(api.ReasonHeaderInvalid, "vp.header", "", err.Error(), err)
	}
	if err := header.check("vp+sd-jwt"); err != nil {
		return nil, ve(api.ReasonHeaderInvalid, "vp.header", "", err.Error(), err)
	}

	var payload vpPayload
	if err := decodePayloadInto(pB64, &payload); err != nil {
		return nil, ve(api.ReasonPayloadInvalid, "vp.payload", "", err.Error(), err)
	}
	if payload.SDAlg != "SM3" {
		return nil, ve(api.ReasonPayloadInvalid, "vp.payload", "_sd_alg", "expected SM3", nil)
	}
	if payload.Type != "VerifiablePresentation" {
		return nil, ve(api.ReasonPayloadInvalid, "vp.payload", "type", "expected VerifiablePresentation", nil)
	}
	if payload.Holder == "" {
		return nil, ve(api.ReasonPayloadInvalid, "vp.payload", "holder", "missing holder", nil)
	}

	// VP 签名验证:holder 公钥直接取自 header.kid(本身就是未压缩 SM2 公钥 hex)
	holderPubHex := header.KID
	sigDER, err := sdjwt.Base64URLDecode(sigB64)
	if err != nil {
		return nil, ve(api.ReasonMalformedJWT, "vp.signature", "", "bad sig base64url", err)
	}
	signingInput := hB64 + "." + pB64
	if err := sm2.Verify(holderPubHex, []byte(signingInput), sigDER); err != nil {
		return nil, ve(api.ReasonSigInvalid, "vp.signature", "", "SM2 verify failed", err)
	}

	// opt-in: nonce / aud / iat / exp
	if cfg.Nonce != "" && payload.Nonce != cfg.Nonce {
		return nil, ve(api.ReasonNonceMismatch, "vp.payload", "nonce", "mismatch", nil)
	}
	if cfg.Aud != "" && payload.Aud != cfg.Aud {
		return nil, ve(api.ReasonAudMismatch, "vp.payload", "aud", "mismatch", nil)
	}
	if cfg.VerifyValidityAt != nil {
		now := *cfg.VerifyValidityAt
		if payload.IAT > 0 && now.Before(time.Unix(payload.IAT, 0)) {
			return nil, ve(api.ReasonValidityOutOfRange, "vp.payload", "iat", "VP not yet valid (iat)", nil)
		}
		if payload.EXP > 0 && now.After(time.Unix(payload.EXP, 0)) {
			return nil, ve(api.ReasonValidityOutOfRange, "vp.payload", "exp", "VP expired", nil)
		}
	}

	// disclosure 摘要 + 解码
	// 合法 digest 集合 = 顶层 _sd ∪ 每个 verifiableCredential[i]._sd
	sdSet := make(map[string]struct{}, len(payload.SD))
	for _, d := range payload.SD {
		sdSet[d] = struct{}{}
	}
	for _, vc := range payload.VCField {
		for _, d := range vc.SD {
			sdSet[d] = struct{}{}
		}
	}
	var innerVCStr string
	var decoded []api.Disclosure
	for _, d := range disclosures {
		digest := b64URL(sm3.Digest([]byte(d)))
		if _, ok := sdSet[digest]; !ok {
			return nil, ve(api.ReasonDigestMissing, "vp.disclosure", "", "digest not in _sd[]", nil)
		}
		raw, err := sdjwt.Base64URLDecode(d)
		if err != nil {
			return nil, ve(api.ReasonDisclosureInvalid, "vp.disclosure", "", "bad disclosure base64url", err)
		}
		var arr []any
		if err := json.Unmarshal(raw, &arr); err != nil {
			return nil, ve(api.ReasonDisclosureInvalid, "vp.disclosure", "", "bad disclosure JSON", err)
		}
		if len(arr) != 3 {
			return nil, ve(api.ReasonDisclosureInvalid, "vp.disclosure", "", "VP disclosure must be 3-element array", nil)
		}
		salt, _ := arr[0].(string)
		name, _ := arr[1].(string)
		valStr, _ := arr[2].(string)
		decoded = append(decoded, api.Disclosure{Salt: salt, ClaimName: name, Value: valStr, Digest: digest})

		// VP disclosure 第 3 元素必须是 "data:application/vc+sd-jwt,<VC>"
		const prefix = "data:application/vc+sd-jwt,"
		if name != "id" || len(valStr) <= len(prefix) || valStr[:len(prefix)] != prefix {
			return nil, ve(api.ReasonDisclosureInvalid, "vp.disclosure", "", "VP disclosure must wrap VC with data:application/vc+sd-jwt, prefix", nil)
		}
		innerVCStr = valStr[len(prefix):]
	}
	if innerVCStr == "" {
		return nil, ve(api.ReasonDisclosureInvalid, "vp.disclosure", "", "no inner VC disclosure found", nil)
	}

	// 递归验证内层 VC(沿用相同 opts,内层 VC 用相同时间点校验有效期)
	innerRes, err := verifyVC(ctx, innerVCStr, issuerPublicKey, opts)
	if err != nil {
		return nil, err // 内层错误透传
	}

	// 交叉校验:VP.iat/exp ∈ [VC.validFrom, VC.validUntil] 闭区间
	if cfg.VerifyValidityAt != nil {
		if err := crossCheckTimeWindow(payload, innerRes, *cfg.VerifyValidityAt); err != nil {
			return nil, err
		}
	}

	// holder 绑定
	if csID, _ := innerRes.CredentialSubject["id"].(string); csID != payload.Holder {
		return nil, ve(api.ReasonHolderMismatch, "vp.cross-check", "holder", fmt.Sprintf("VP.holder=%q but inner VC subject.id=%q", payload.Holder, csID), nil)
	}

	return &api.VPVerifyResult{
		Holder:      payload.Holder,
		Nonce:       payload.Nonce,
		Aud:         payload.Aud,
		IssuedAt:    optionalTime(payload.IAT),
		ExpiresAt:   optionalTime(payload.EXP),
		Disclosures: decoded,
		InnerVC:     innerRes,
	}, nil
}

// crossCheckTimeWindow: VP.iat/exp 必须落在 [VC.validFrom, VC.validUntil] 闭区间内。
func crossCheckTimeWindow(vp vpPayload, vc *api.VCVerifyResult, now time.Time) error {
	if vc.ValidFrom != nil && vp.IAT > 0 {
		if time.Unix(vp.IAT, 0).Before(*vc.ValidFrom) {
			return ve(api.ReasonValidityWindowConflict, "vp.cross-check", "iat", "VP.iat < VC.validFrom", nil)
		}
	}
	if vc.ValidUntil != nil && vp.EXP > 0 {
		if time.Unix(vp.EXP, 0).After(*vc.ValidUntil) {
			return ve(api.ReasonValidityWindowConflict, "vp.cross-check", "exp", "VP.exp > VC.validUntil", nil)
		}
	}
	return nil
}

func decodePayloadInto(pB64 string, dst any) error {
	raw, err := sdjwt.Base64URLDecode(pB64)
	if err != nil {
		return fmt.Errorf("bad base64url payload: %w", err)
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("bad payload JSON: %w", err)
	}
	return nil
}
