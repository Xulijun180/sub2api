package routes

import (
	"github.com/Wei-Shaw/sub2api/internal/handler"
	ratelimit "github.com/Wei-Shaw/sub2api/internal/middleware"
	"github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"log"
	"time"
)

func RegisterLuxOIDC(r *gin.Engine, v1 *gin.RouterGroup, h *handler.Handlers, auth middleware.JWTAuthMiddleware, settings *service.SettingService, limiter *middleware.PanelRateLimiter, db *redis.Client) {
	if db == nil || h == nil || h.Auth == nil {
		return
	}
	p, err := h.Auth.LuxProvider(db)
	if err != nil {
		log.Print("LUX OIDC disabled: signing key unavailable")
		return
	}
	r.GET("/.well-known/openid-configuration", p.Discovery)
	rate := ratelimit.NewRateLimiter(db)
	api := v1.Group("/lux", func(c *gin.Context) { c.Header("Cache-Control", "no-store"); c.Header("Pragma", "no-cache"); c.Next() })
	api.GET("/jwks", p.Keys)
	api.POST("/token", rate.LimitWithOptions("lux-token", 60, time.Minute, mcpRateLimitOptions), p.Token)
	api.POST("/revoke", rate.LimitWithOptions("lux-revoke", 60, time.Minute, mcpRateLimitOptions), p.Revoke)
	guard := middleware.BackendModeUserGuard(settings)
	panel := api.Group("/panel", gin.HandlerFunc(auth), guard, limiter.Global())
	panel.POST("/authorize", rate.LimitWithOptions("lux-approve", 20, time.Minute, mcpRateLimitOptions), p.Authorize)
	panel.GET("/devices", p.Devices)
	panel.DELETE("/devices/:id", p.Devices)
	read := api.Group("", rate.LimitWithOptions("lux-read", 600, time.Minute, mcpRateLimitOptions), p.Read, guard, limiter.Global())
	read.GET("/userinfo", p.Profile)
	for _, group := range []*gin.RouterGroup{panel.Group("/agents"), read.Group("/agents", handler.LuxKeyPermission)} {
		group.GET("/keys", h.APIKey.Agents().LuxList)
		group.POST("/keys", rate.LimitWithOptions("lux-create", 20, time.Minute, mcpRateLimitOptions), h.APIKey.Agents().LuxCreate)
		group.POST("/import", rate.LimitWithOptions("lux-import", 30, time.Minute, mcpRateLimitOptions), h.APIKey.Agents().LuxImport)
	}
	read.GET("/auth/me", p.Profile)
	read.GET("/usage/dashboard/stats", limiter.Heavy(), h.Usage.DashboardStats)
	read.GET("/usage/dashboard/trend", limiter.Heavy(), h.Usage.DashboardTrend)
	read.GET("/usage/dashboard/models", limiter.Heavy(), h.Usage.DashboardModels)
	read.GET("/groups/available", h.APIKey.GetAvailableGroups)
	read.GET("/model-plaza", h.ModelPlaza.Get)
	read.GET("/channel-monitors", h.ChannelMonitor.List)
	read.GET("/payment/orders/my", h.Payment.GetMyOrders)
}
