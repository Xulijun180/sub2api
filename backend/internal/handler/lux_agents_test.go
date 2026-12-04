package handler

import (
 "context"
 "errors"
 "sync"
 "github.com/Wei-Shaw/sub2api/internal/pkg/pagination"
 "github.com/Wei-Shaw/sub2api/internal/service"
 "github.com/gin-gonic/gin"
)
type agentFixture struct{mu sync.Mutex;rows []service.APIKey}
func(f *agentFixture)List(ctx context.Context,u int64,p pagination.PaginationParams,filters service.APIKeyListFilters)([]service.APIKey,*pagination.PaginationResult,error){
 f.mu.Lock();defer f.mu.Unlock()
 return append([]service.APIKey{},f.rows...),&pagination.PaginationResult{Total:int64(len(f.rows))},nil
}
func(f *agentFixture)GetByID(ctx context.Context,id int64)(*service.APIKey,error){
 f.mu.Lock();defer f.mu.Unlock()
 for _,v:=range f.rows{if v.ID==id{return &v,nil}}
 return nil,errors.New("not found")
}
func(f *agentFixture)Create(ctx context.Context,u int64,in service.CreateAPIKeyRequest)(*service.APIKey,error){
 f.mu.Lock();defer f.mu.Unlock()
 k:=f.rows[0];k.ID=int64(len(f.rows)+1);k.Name=in.Name;k.UserID=u;k.GroupID=in.GroupID;k.Key="fixture-key-new-0002"
 f.rows=append(f.rows,k);return &k,nil
}
func registerAgentFixture(api *gin.RouterGroup,p *LuxOIDC){
 g:=&service.Group{ID:12,Platform:"openai",Status:"active"}
 h:=&LuxAgents{&agentFixture{rows:[]service.APIKey{{ID:1,Name:"已有开发密钥",Key:"fixture-key-old-0001",Status:"active",UserID:46,GroupID:&g.ID,Group:g}}}}
 a:=api.Group("/agents",p.Read,LuxKeyPermission)
 a.GET("/keys",h.LuxList);a.POST("/keys",h.LuxCreate);a.POST("/import",h.LuxImport)
}
