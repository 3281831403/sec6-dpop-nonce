sec6-dpop-nonce
===============

审计发现 1) 每个请求须附的 DPoP 证明把访问令牌与持有者密钥绑定，三段点分隔，头部 base64url JSON 的 typ 写成大小写变体仍被接受，而它须逐字符等于 dpop+jwt，头部还须带算法与 JWK 公钥；2) 签名按 JWK 的 RFC 7638 指纹查登记表取共享密钥，做 HMAC-SHA256 小写十六进制却只比前缀；3) 被拒绝的证明先把 jti 占进重放集合，合法证明反被拒；4) htu 未去掉查询串与片段，整数 iat 既未卡住当前时间加允许偏移，也未卡住最大年龄；5) 策略要求 nonce 时缺失仍放行，请求带访问令牌时 ath 未按令牌 ASCII 字节的 SHA-256 左半做无填充 base64url，声明令牌指纹时也未与证明密钥指纹比对。判定口径：声明体同为 base64url JSON；JWK 指纹只取类型规定成员（EC 为 crv、kty、x、y，RSA 为 e、kty、n，对称为 k、kty），成员非空，按成员名字典序序列化为无空格 JSON 后 SHA-256 再 base64url 无填充，额外成员与书写顺序不影响结果；jti 非空，htm 与请求方法逐字符相等且区分大小写，htu 等于去掉查询串与片段后的 URL，签名须整段比较；策略要求 nonce 时须存在且逐字符相等，未要求时携带也须匹配；全部校验通过后才登记 jti，重复标识立即拒绝；拒绝原因依次为 malformed、typ、alg、jwk、signature、jti、replay、htm、htu、iat、nonce、ath、binding，通过返回密钥指纹。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |