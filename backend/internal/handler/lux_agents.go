package handler

import (
	"context"
	"github.com/Wei-Shaw/sub2api/internal/pkg/pagination"
	"github.com/Wei-Shaw/sub2api/internal/pkg/response"
	"github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"strings"
)

type luxAgentStore interface{
 List(context.Context,int64,pagination.PaginationParams,service.APIKeyListFilters)([]service.APIKey,*pagination.PaginationResult,error)
 GetByID(context.Context,int64)(*service.APIKey,error)
 Create(context.Context,int64,service.CreateAPIKeyRequest)(*service.APIKey,error)
}
type LuxAgents struct{apiKeyService luxAgentStore}
func(h *APIKeyHandler) Agents()*LuxAgents{return &LuxAgents{h.apiKeyService}}
func LuxKeyPermission(c *gin.Context) {
	if !c.GetBool("lux.keys") {
		c.AbortWithStatusJSON(403, gin.H{"code": 403, "reason": "KEY_SCOPE_REQUIRED"})
		return
	}
	c.Next()
}

func luxSummary(k *service.APIKey) gin.H {
	status := k.Status
	if k.IsExpired() {
		status = "expired"
	} else if k.IsQuotaExhausted() {
		status = "quota_exhausted"
	}
	suffix := "••••"
	if len(k.Key) > 10 {
		suffix += k.Key[len(k.Key)-4:]
	}
	return gin.H{"id": k.ID, "name": k.Name, "suffix": suffix, "status": status, "group_id": k.GroupID}
}
func (h *LuxAgents) LuxList(c *gin.Context) {
	sub, ok := middleware.GetAuthSubjectFromContext(c)
	if !ok {
		response.Unauthorized(c, "请登录")
		return
	}
	page, size := response.ParsePagination(c)
	keys, result, err := h.apiKeyService.List(c.Request.Context(), sub.UserID, pagination.PaginationParams{Page: page, PageSize: size, SortBy: "created_at", SortOrder: "desc"}, service.APIKeyListFilters{})
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	items := make([]gin.H, 0, len(keys))
	for i := range keys {
		if keys[i].UserID == sub.UserID {
			items = append(items, luxSummary(&keys[i]))
		}
	}
	response.Paginated(c, items, result.Total, page, size)
}
func (h *LuxAgents) LuxCreate(c *gin.Context) {
	sub, ok := middleware.GetAuthSubjectFromContext(c)
	if !ok {
		response.Unauthorized(c, "请登录")
		return
	}
	var in struct {
		Name      string
		GroupID   int64
		RequestID string
	}
	if c.ShouldBindJSON(&in) != nil || in.GroupID <= 0 || !luxRandom.MatchString(in.RequestID) {
		response.BadRequest(c, "请检查分组和名称")
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len([]rune(in.Name)) > 64 {
		response.BadRequest(c, "请检查密钥名称")
		return
	}
	c.Request.Header.Set("Idempotency-Key", in.RequestID)
	executeUserIdempotentJSON(c, "lux.agents.create", in, service.DefaultWriteIdempotencyTTL(), func(ctx context.Context) (any, error) {
		k, err := h.apiKeyService.Create(ctx, sub.UserID, service.CreateAPIKeyRequest{Name: in.Name, GroupID: &in.GroupID})
		if err != nil {
			return nil, err
		}
		return luxSummary(k), nil
	})
}
func luxCompatible(g *service.Group, agent string) bool {
	if g == nil || !g.IsActive() {
		return false
	}
	if g.ClaudeCodeOnly {
		return agent == "claude"
	}
	switch agent {
	case "claude":
		return g.Platform == "anthropic" || g.Platform == "openai" && g.AllowMessagesDispatch
	case "codex":
		return g.Platform == "openai" || g.Platform == "gemini"
	case "opencode":
		return g.Platform == "openai" || g.Platform == "anthropic" || g.Platform == "gemini"
	}
	return false
}
func (h *LuxAgents) LuxImport(c *gin.Context) {
	sub, ok := middleware.GetAuthSubjectFromContext(c)
	if !ok {
		response.Unauthorized(c, "请登录")
		return
	}
	var in struct {
		ID, GroupID int64
		Agent       string
	}
	if c.ShouldBindJSON(&in) != nil || in.ID <= 0 || in.GroupID <= 0 {
		response.BadRequest(c, "请选择密钥和客户端")
		return
	}
	k, err := h.apiKeyService.GetByID(c.Request.Context(), in.ID)
	if err != nil || k == nil || k.UserID != sub.UserID {
		response.NotFound(c, "密钥不可用")
		return
	}
	if k.GroupID == nil || *k.GroupID != in.GroupID || !k.IsActive() || k.IsExpired() || k.IsQuotaExhausted() || !luxCompatible(k.Group, in.Agent) {
		response.Error(c, 409, "请刷新密钥列表，检查状态和分组")
		return
	}
	c.Header("Cache-Control", "no-store")
	response.Success(c, gin.H{"key": k.Key, "platform": k.Group.Platform, "id": k.ID, "group": in.GroupID})
}
