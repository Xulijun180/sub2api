package handler

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/response"
	"github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/redis/go-redis/v9"
)

// One first-party public native client. Its credentials never work as panel JWTs.
const (
	luxIssuer     = "https://www.claudeip.online"
	luxClient     = "lux-switch"
	luxScope      = "openid profile email lux.read"
	luxAgentScope = luxScope + " lux.keys"
	luxLife       = 30 * 24 * time.Hour
	luxAccess     = 10 * time.Minute
	luxPrefix     = "lux:oidc:v1:"
)

var luxRandom = regexp.MustCompile("^[A-Za-z0-9_-]{43}$")
var luxLoopback = regexp.MustCompile("^http://127[.]0[.]0[.]1:([1-9][0-9]{3,4})/lux/callback$")

type LuxOIDC struct {
	db     *redis.Client
	key    *rsa.PrivateKey
	kid    string
	lookup func(context.Context, int64) (*service.User, error)
}

func (h *AuthHandler) LuxProvider(db *redis.Client) (*LuxOIDC, error) {
	data, err := os.ReadFile("/app/data/lux-oidc/signing.pem")
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("invalid OIDC key")
	}
	raw, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := raw.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() < 2048 || key.Validate() != nil {
		return nil, errors.New("invalid OIDC RSA key")
	}
	return &LuxOIDC{db, key, luxHash(string(key.N.Bytes()))[:16], h.userService.GetByID}, nil
}
func luxB64(b []byte) string  { return base64.RawURLEncoding.EncodeToString(b) }
func luxHash(s string) string { h := sha256.Sum256([]byte(s)); return luxB64(h[:]) }
func luxNew() string          { b := make([]byte, 32); rand.Read(b); return luxB64(b) }
func (p *LuxOIDC) Discovery(c *gin.Context) {
	base := luxIssuer + "/api/v1/lux/"
	c.JSON(200, gin.H{"issuer": luxIssuer, "authorization_endpoint": luxIssuer + "/lux/authorize", "token_endpoint": base + "token", "revocation_endpoint": base + "revoke", "jwks_uri": base + "jwks", "userinfo_endpoint": base + "userinfo",
		"response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code", "refresh_token"}, "subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"}, "scopes_supported": strings.Fields(luxAgentScope), "token_endpoint_auth_methods_supported": []string{"none"}, "revocation_endpoint_auth_methods_supported": []string{"none"}, "code_challenge_methods_supported": []string{"S256"}})
}
func (p *LuxOIDC) Keys(c *gin.Context) {
	c.JSON(200, gin.H{"keys": []gin.H{{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": p.kid, "n": luxB64(p.key.N.Bytes()), "e": luxB64(big.NewInt(int64(p.key.E)).Bytes())}}})
}

type luxCode struct {
	Keys                       bool
	UID, Version               int64
	Redirect, Challenge, Nonce string
}
type luxGrant struct {
	Keys                                       bool
	UID, Version, Created, Expiry, AccessUntil int64
	Access, Refresh                            string
}

func luxID(uid int64) string     { return strconv.FormatInt(uid, 10) }
func luxIndex(uid int64) string  { return luxPrefix + "devices:" + luxID(uid) }
func luxDevice(id string) string { return luxPrefix + "device:" + id }
func luxValid(q url.Values) bool {
	m := luxLoopback.FindStringSubmatch(q.Get("redirect_uri"))
	if m == nil {
		return false
	}
	port, _ := strconv.Atoi(m[1])
	for _, vs := range q {
		if len(vs) != 1 {
			return false
		}
	}
	return port >= 1024 && port <= 65535 && q.Get("client_id") == luxClient && (q.Get("scope") == luxScope || q.Get("scope") == luxAgentScope) && q.Get("response_type") == "code" && q.Get("code_challenge_method") == "S256" && luxRandom.MatchString(q.Get("code_challenge")) && luxRandom.MatchString(q.Get("state")) && luxRandom.MatchString(q.Get("nonce"))
}
func (p *LuxOIDC) Authorize(c *gin.Context) {
	var in struct {
		Query   string
		Allow   bool
		Account int64
	}
	sub, ok := middleware.GetAuthSubjectFromContext(c)
	if !ok || c.GetHeader("Origin") != luxIssuer || c.ContentType() != "application/json" || c.ShouldBindJSON(&in) != nil || len(in.Query) > 1800 || in.Account != sub.UserID {
		response.Error(c, 403, "请刷新页面确认账户")
		return
	}
	q, err := url.ParseQuery(in.Query)
	if err != nil || !luxValid(q) {
		response.Error(c, 400, "无效的应用授权请求")
		return
	}
	result := url.Values{"state": {q.Get("state")}, "iss": {luxIssuer}}
	if !in.Allow {
		result.Set("error", "access_denied")
	} else {
		ctx := c.Request.Context()
		u, err := p.lookup(ctx, sub.UserID)
		if err != nil || !u.IsActive() {
			response.Error(c, 401, "请重新登录")
			return
		}
		code := luxNew()
		data, _ := json.Marshal(luxCode{q.Get("scope") == luxAgentScope, u.ID, u.TokenVersion, q.Get("redirect_uri"), q.Get("code_challenge"), q.Get("nonce")})
		if err := p.db.Set(ctx, luxPrefix+"code:"+luxHash(code), data, 90*time.Second).Err(); err != nil {
			response.Error(c, 503, "授权服务暂不可用")
			return
		}
		result.Set("code", code)
	}
	response.Success(c, gin.H{"redirect": q.Get("redirect_uri") + "?" + result.Encode()})
}
func luxForm(c *gin.Context) url.Values {
	if c.ContentType() != "application/x-www-form-urlencoded" || c.Request.URL.RawQuery != "" {
		return nil
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
	if c.Request.ParseForm() != nil {
		return nil
	}
	for _, v := range c.Request.PostForm {
		if len(v) != 1 {
			return nil
		}
	}
	if c.Request.PostForm.Get("client_id") != luxClient {
		return nil
	}
	return c.Request.PostForm
}
func (p *LuxOIDC) Token(c *gin.Context) {
	f := luxForm(c)
	if f == nil {
		c.JSON(400, gin.H{"error": "invalid_request"})
		return
	}
	ctx := c.Request.Context()
	var g luxGrant
	var id, old, nonce string
	now := time.Now()
	invalid := func() { c.JSON(400, gin.H{"error": "invalid_grant"}) }
	switch f.Get("grant_type") {
	case "authorization_code":
		code, verifier := f.Get("code"), f.Get("code_verifier")
		if !luxRandom.MatchString(code) || !luxRandom.MatchString(verifier) {
			invalid()
			return
		}
		data, err := p.db.GetDel(ctx, luxPrefix+"code:"+luxHash(code)).Bytes()
		var ticket luxCode
		if err != nil || json.Unmarshal(data, &ticket) != nil || ticket.Redirect != f.Get("redirect_uri") || subtle.ConstantTimeCompare([]byte(ticket.Challenge), []byte(luxHash(verifier))) != 1 {
			invalid()
			return
		}
		id, nonce = luxNew(), ticket.Nonce
		g = luxGrant{Keys: ticket.Keys, UID: ticket.UID, Version: ticket.Version, Created: now.Unix(), Expiry: now.Add(luxLife).Unix()}
	case "refresh_token":
		var valid bool
		id, old, g, valid = p.resolve(ctx, f.Get("refresh_token"), true)
		if !valid {
			invalid()
			return
		}
	default:
		c.JSON(400, gin.H{"error": "unsupported_grant_type"})
		return
	}
	u, err := p.lookup(ctx, g.UID)
	if err != nil || !u.IsActive() || u.TokenVersion != g.Version {
		invalid()
		return
	}
	access, refresh := id+"."+luxNew(), id+"."+luxNew()
	g.Access, g.Refresh, g.AccessUntil = luxHash(access), luxHash(refresh), min(g.Expiry, now.Add(luxAccess).Unix())
	result := gin.H{"access_token": access, "token_type": "Bearer", "expires_in": g.AccessUntil - now.Unix(), "refresh_token": refresh, "scope": luxScope}
	if g.Keys {
		result["scope"] = luxAgentScope
	}
	if nonce != "" {
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"iss": luxIssuer, "sub": luxID(u.ID), "aud": luxClient, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "nonce": nonce})
		token.Header["kid"] = p.kid
		signed, e := token.SignedString(p.key)
		if e != nil {
			c.JSON(500, gin.H{"error": "server_error"})
			return
		}
		result["id_token"] = signed
	}
	data, _ := json.Marshal(g)
	// Compare-and-swap prevents reuse of a rotated credential or resurrection after revocation.
	ok, err := p.db.Eval(ctx, `local v=redis.call("get",KEYS[1])
 if (ARGV[1]=="" and v) or (ARGV[1]~="" and v~=ARGV[1]) then return 0 end
 redis.call("set",KEYS[1],ARGV[2],"EX",ARGV[3])
 redis.call("zremrangebyscore",KEYS[2],"-inf",ARGV[4])
 redis.call("zadd",KEYS[2],ARGV[5],ARGV[6])
 redis.call("expire",KEYS[2],2592100)
 return 1`, []string{luxDevice(id), luxIndex(g.UID)}, old, string(data), g.Expiry-now.Unix(), now.Unix(), g.Expiry, id).Int()
	if err != nil {
		c.JSON(503, gin.H{"error": "temporarily_unavailable"})
		return
	}
	if ok != 1 {
		invalid()
		return
	}
	c.JSON(200, result)
}
func (p *LuxOIDC) resolve(ctx context.Context, token string, refresh bool) (string, string, luxGrant, bool) {
	id, proof, _ := strings.Cut(token, ".")
	var g luxGrant
	if !luxRandom.MatchString(id) || !luxRandom.MatchString(proof) {
		return "", "", g, false
	}
	raw, err := p.db.Get(ctx, luxDevice(id)).Result()
	if err != nil || json.Unmarshal([]byte(raw), &g) != nil || g.Expiry <= time.Now().Unix() {
		return "", "", g, false
	}
	expected := g.Access
	if refresh {
		expected = g.Refresh
	} else if g.AccessUntil <= time.Now().Unix() {
		return "", "", g, false
	}
	return id, raw, g, subtle.ConstantTimeCompare([]byte(expected), []byte(luxHash(token))) == 1
}
func (p *LuxOIDC) remove(ctx context.Context, uid int64, id string) error {
	_, err := p.db.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
		pipe.Del(ctx, luxDevice(id))
		pipe.ZRem(ctx, luxIndex(uid), id)
		return nil
	})
	return err
}
func (p *LuxOIDC) Revoke(c *gin.Context) {
	f := luxForm(c)
	if f == nil {
		c.JSON(400, gin.H{"error": "invalid_request"})
		return
	}
	ctx := c.Request.Context()
	for _, refresh := range []bool{true, false} {
		if id, _, g, ok := p.resolve(ctx, f.Get("token"), refresh); ok {
			if p.remove(ctx, g.UID, id) != nil {
				c.JSON(503, gin.H{"error": "temporarily_unavailable"})
				return
			}
			break
		}
	}
	c.JSON(200, gin.H{})
}
func (p *LuxOIDC) Devices(c *gin.Context) {
	sub, ok := middleware.GetAuthSubjectFromContext(c)
	if !ok {
		response.Error(c, 401, "请登录")
		return
	}
	ctx := c.Request.Context()
	if c.Request.Method == "DELETE" {
		id := c.Param("id")
		if !luxRandom.MatchString(id) || c.GetHeader("Origin") != luxIssuer {
			response.Error(c, 403, "请求无效")
			return
		}
		if _, err := p.db.ZScore(ctx, luxIndex(sub.UserID), id).Result(); err != nil {
			response.Error(c, 404, "未找到授权")
			return
		}
		if p.remove(ctx, sub.UserID, id) != nil {
			response.Error(c, 503, "撤销失败")
			return
		}
		response.Success(c, gin.H{})
		return
	}
	devs, err := p.db.ZRevRangeByScoreWithScores(ctx, luxIndex(sub.UserID), &redis.ZRangeBy{Min: luxID(time.Now().Unix() + 1), Max: "+inf"}).Result()
	if err != nil {
		response.Error(c, 503, "加载失败")
		return
	}
	out := []gin.H{}
	for _, d := range devs {
		out = append(out, gin.H{"id": d.Member, "created": int64(d.Score) - int64(luxLife/time.Second), "expires": int64(d.Score)})
	}
	response.Success(c, out)
}
func (p *LuxOIDC) Read(c *gin.Context) {
	ctx := c.Request.Context()
	t, ok := strings.CutPrefix(c.GetHeader("Authorization"), "Bearer ")
	_, _, g, valid := p.resolve(ctx, t, false)
	if !ok || !valid {
		c.AbortWithStatusJSON(401, gin.H{"error": "invalid_token"})
		return
	}
	u, err := p.lookup(ctx, g.UID)
	if err != nil || !u.IsActive() || u.TokenVersion != g.Version {
		c.AbortWithStatusJSON(401, gin.H{"error": "invalid_token"})
		return
	}
	c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: u.ID, Concurrency: u.Concurrency})
	c.Set(string(middleware.ContextKeyUserRole), service.RoleUser)
	c.Set("lux.keys", g.Keys)
	c.Set("lux.account", u)
	c.Next()
}
func (p *LuxOIDC) Profile(c *gin.Context) {
	u := c.MustGet("lux.account").(*service.User)
	if c.FullPath() == "/api/v1/lux/userinfo" {
		c.JSON(200, gin.H{"sub": luxID(u.ID), "preferred_username": u.Username, "email": u.Email})
		return
	}
	response.Success(c, gin.H{"id": u.ID, "username": u.Username, "email": u.Email, "balance": u.Balance, "concurrency": u.Concurrency, "agent_keys": c.GetBool("lux.keys")})
}
