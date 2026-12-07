// Package sm2 封装 SM2 验签,固定 user ID "1234567812345678",
// 接受未压缩 hex 公钥(04 前缀,130 字符)或裸 X||Y(128 字符)。
package sm2

import (
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/emmansun/gmsm/sm2"
)

// Verify 验证 SM2 ASN.1 DER 签名。
// pubKeyHex: 公钥 hex(130 字符 04 前缀,或 128 字符裸 X||Y)
// msg: 原文字节(通常是 "header.payload")
// sigDER: ASN.1 DER 编码的签名值
// user ID 默认 "1234567812345678"(传 nil 给 emmansun 即用此默认值)。
func Verify(pubKeyHex string, msg, sigDER []byte) error {
	if len(pubKeyHex) == 0 {
		return errors.New("empty public key hex")
	}
	// 兼容 128 字符裸 X||Y:前补 04
	if len(pubKeyHex) == 128 {
		pubKeyHex = "04" + pubKeyHex
	}
	keyBytes, err := hex.DecodeString(pubKeyHex)
	if err != nil {
		return fmt.Errorf("invalid public key hex: %w", err)
	}
	pub, err := sm2.NewPublicKey(keyBytes)
	if err != nil {
		return fmt.Errorf("invalid SM2 public key: %w", err)
	}
	if !sm2.VerifyASN1WithSM2(pub, nil, msg, sigDER) {
		return errors.New("SM2 signature verification failed")
	}
	return nil
}
