package handler

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func luxFixture(t *testing.T) (*gin.Engine, *LuxOIDC, *service.User) {
	db := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	t.Cleanup(func() { db.Close() })
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	u := &service.User{ID: 46, Username: "Demo", Email: "fixture@example.invalid", Balance: 21.55, Status: service.StatusActive, TokenVersion: 314, Concurrency: 5}
	p := &LuxOIDC{db, k, "test", func(ctx context.Context, id int64) (*service.User, error) { require.Equal(t, u.ID, id); return u, nil }}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	api := r.Group("/api/v1/lux")
	panel := api.Group("/panel", func(c *gin.Context) {
		if c.GetHeader("Authorization") != "Bearer test-panel" {
			c.AbortWithStatus(401)
			return
		}
		c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: u.ID})
		c.Next()
	})
	panel.POST("/authorize", p.Authorize)
	panel.GET("/devices", p.Devices)
	panel.DELETE("/devices/:id", p.Devices)
	api.GET("/jwks", p.Keys)
	api.POST("/token", p.Token)
	api.POST("/revoke", p.Revoke)
	api.GET("/userinfo", p.Read, p.Profile)
	api.GET("/auth/me", p.Read, p.Profile)
 registerAgentFixture(api,p)
	r.GET("/.well-known/openid-configuration", p.Discovery)
	return r, p, u
}
func TestLuxOIDC(t *testing.T) {
	r, p, u := luxFixture(t)
	call := func(method, path, body, bearer string, status int) map[string]any {
		req := httptest.NewRequest(method, "/api/v1/lux/"+path, strings.NewReader(body))
		req.Header.Set("Origin", luxIssuer)
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if strings.HasPrefix(path, "panel/") {
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		require.Equal(t, status, w.Code, path)
		var res map[string]any
		if w.Body.Len() > 0 {
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &res))
		}
		return res
	}
	verifier, nonce, state := luxNew(), luxNew(), luxNew()
	cb := "http://127.0.0.1:41237/lux/callback"
	q := url.Values{"response_type": {"code"}, "code_challenge_method": {"S256"}, "scope": {luxScope}, "code_challenge": {luxHash(verifier)}, "nonce": {nonce}, "state": {state}, "redirect_uri": {cb}, "client_id": {luxClient}}
	auth := func(allow bool) url.Values {
		data, _ := json.Marshal(gin.H{"allow": allow, "query": q.Encode(), "account": 46})
		res := call("POST", "panel/authorize", string(data), "test-panel", 200)
		uri, e := url.Parse(res["data"].(map[string]any)["redirect"].(string))
		require.NoError(t, e)
		require.Equal(t, state, uri.Query().Get("state"))
		return uri.Query()
	}
	require.Equal(t, "access_denied", auth(false).Get("error"))
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {luxClient}, "redirect_uri": {cb}, "code_verifier": {verifier}, "code": {auth(true).Get("code")}}
	grant := call("POST", "token", form.Encode(), "", 200)
	call("POST", "token", form.Encode(), "", 400)
	id, err := jwt.Parse(grant["id_token"].(string), func(*jwt.Token) (any, error) { return &p.key.PublicKey, nil }, jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(luxIssuer), jwt.WithAudience(luxClient))
	require.NoError(t, err)
	require.Equal(t, nonce, id.Claims.(jwt.MapClaims)["nonce"])
	access := grant["access_token"].(string)
	call("GET","agents/keys","",access,403)
 require.Equal(t, "46", call("GET", "userinfo", "", access, 200)["sub"])
	require.Len(t, call("GET", "panel/devices", "", "test-panel", 200)["data"], 1)
	refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {luxClient}, "refresh_token": {grant["refresh_token"].(string)}}
	next := call("POST", "token", refresh.Encode(), "", 200)
	call("POST", "token", refresh.Encode(), "", 400)
	call("GET", "auth/me", "", access, 401)
	access = next["access_token"].(string)
	call("GET", "auth/me", "", access, 200)
	u.TokenVersion++
	call("GET", "auth/me", "", access, 401)
	u.TokenVersion--
	call("DELETE", "panel/devices/"+strings.Split(access, ".")[0], "", "test-panel", 200)
	call("GET", "auth/me", "", access, 401)
	require.Empty(t, call("GET", "panel/devices", "", "test-panel", 200)["data"])
	form.Set("code", auth(true).Get("code"))
	form.Set("code_verifier", luxNew())
	call("POST", "token", form.Encode(), "", 400)
	q.Set("scope",luxAgentScope)
 form.Set("code_verifier",verifier);form.Set("code",auth(true).Get("code"))
 grant=call("POST","token",form.Encode(),"",200)
 require.Equal(t,luxAgentScope,grant["scope"])
 access=grant["access_token"].(string)
 keys:=call("GET","agents/keys","",access,200)
 summary,_:=json.Marshal(keys);require.NotContains(t,string(summary),"fixture-key-")
 create,_:=json.Marshal(gin.H{"Name":"test","GroupID":12,"RequestID":luxNew()})
 created:=call("POST","agents/keys",string(create),access,200)
 require.NotContains(t,created["data"],"key")
 call("POST","agents/import",`{"Agent":"claude","ID":2,"GroupID":12}`,access,409)
 result:=call("POST","agents/import",`{"Agent":"codex","ID":2,"GroupID":12}`,access,200)
 require.Equal(t,"fixture-key-new-0002",result["data"].(map[string]any)["key"])
 refresh.Set("refresh_token",grant["refresh_token"].(string))
 renewed:=call("POST","token",refresh.Encode(),"",200)
 require.Equal(t,luxAgentScope,renewed["scope"])
 call("GET","agents/keys","",renewed["access_token"].(string),200)
 q.Set("redirect_uri", "http://localhost:4455/lux/callback")
	require.False(t, luxValid(q))
}
func TestLuxBrowserFixture(t *testing.T) {
	if os.Getenv("LUX_INTEGRATION") != "1" {
		t.Skip()
	}
	r, _, _ := luxFixture(t)
	s := httptest.NewServer(r)
	defer s.Close()
	t.Log("Fixture", s.URL)
	for i := 0; i < 480; i++ {
		if _, err := os.Stat("../../../fixture.done"); err == nil {
			return
		}
		time.Sleep(time.Second)
	}
}

var _ = http.StatusOK
