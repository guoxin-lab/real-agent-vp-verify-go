package codec

// issuerPubKeyHex 是 VP 内嵌 VC 的签发方固定公钥(未压缩 SM2,130 hex 字符,04 前缀)。
// 该 SDK 专用:VC 必须由此公钥对应的私钥签发,否则签名校验失败。
const issuerPubKeyHex = "04898ffef8ac755f351b1d923a83dd910cf4f54b913e56e6dcf39c320c11adc936c097d7bcac66e79c565718823d43fd9db7ffcababf02d17d75aab2ac30465ab6"
