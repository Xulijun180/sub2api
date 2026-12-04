//go:build unit

package service

import (
	"context"
	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestSeedancePerRequestFlatPrice(t *testing.T) {
	price := 1.0
	group := &Group{ID: 51, ModelPricing: []ChannelModelPricing{{Models: []string{"seedance-2.5"}, BillingMode: BillingModePerRequest, PerRequestPrice: &price}}}
	billing := NewBillingService(&config.Config{}, nil)
	svc := &OpenAIGatewayService{billingService: billing, resolver: NewModelPricingResolver(nil, billing)}
	key := &APIKey{Group: group, GroupID: &group.ID}
	for _, duration := range []int{4, 8, 15} {
		for _, resolution := range []string{"480p", "720p", "1080p"} {
			result := &OpenAIForwardResult{Model: "seedance-2.5", VideoCount: 1, VideoDurationSeconds: duration, VideoResolution: resolution}
			cost := svc.calculateOpenAIVideoCost(context.Background(), result.Model, key, result, 1)
			require.Equal(t, 1.0, cost.TotalCost)
			require.Equal(t, 1.0, cost.ActualCost)
			require.Equal(t, string(BillingModePerRequest), cost.BillingMode)
		}
	}
	require.True(t, SeedancePerRequestBillingEnabled(group, "seedance-2.5"))
	require.False(t, SeedancePerRequestBillingEnabled(group, "different-model"))
}

func TestSeedancePerRequestRecordsUsageAndBalanceDebitWithoutTokens(t *testing.T) {
	price := 1.0
	group := &Group{ID: 51, Platform: PlatformOpenAI, RateMultiplier: 2, VideoRateIndependent: true, VideoRateMultiplier: 1, ModelPricing: []ChannelModelPricing{{Models: []string{"seedance-2.5"}, BillingMode: BillingModePerRequest, PerRequestPrice: &price}}}
	logs := &openAIRecordUsageLogRepoStub{inserted: true}
	billing := &openAIRecordUsageBillingRepoStub{}
	svc := newOpenAIRecordUsageServiceForTest(logs, &openAIRecordUsageUserRepoStub{}, &openAIRecordUsageSubRepoStub{}, nil)
	svc.resolver = NewModelPricingResolver(nil, svc.billingService)
	svc.usageBillingRepo = billing
	err := svc.RecordUsage(context.Background(), &OpenAIRecordUsageInput{
		Result: &OpenAIForwardResult{RequestID: "seedance-flat-test", Model: "seedance-2.5", BillingModel: "seedance-2.5", VideoCount: 1, VideoDurationSeconds: 4, VideoResolution: "480p"},
		APIKey: &APIKey{ID: 697, GroupID: &group.ID, Group: group},
		User:   &User{ID: 1}, Account: &Account{ID: 267, Platform: PlatformOpenAI},
	})
	require.NoError(t, err)
	require.Equal(t, 1, logs.calls)
	require.Equal(t, 1.0, logs.lastLog.ActualCost)
	require.Equal(t, 0, logs.lastLog.OutputTokens)
	require.Equal(t, string(BillingModePerRequest), *logs.lastLog.BillingMode)
	require.Equal(t, 1, billing.calls)
	require.Equal(t, 1.0, billing.lastCmd.BalanceCost)
	require.Equal(t, "grok-video:seedance-flat-test", billing.lastCmd.RequestID)
}

func TestSeedanceChannelVideoBilling(t *testing.T) {
	for _, tc := range []struct {
		resolution  string
		seconds     int
		price, want float64
	}{
		{"480p", 4, 0.35, 1.4}, {"720p", 6, 0.75, 4.5}, {"1080p", 6, 1.85, 11.1}, {"720p", 8, 0.75, 6}, {"720p", 6, 0.9, 5.4},
	} {
		t.Run(tc.resolution+time.Duration(tc.seconds).String(), func(t *testing.T) {
			group := &Group{ID: 51, Platform: PlatformOpenAI, RateMultiplier: 1, VideoRateIndependent: true, VideoRateMultiplier: 1}
			key := &APIKey{ID: 697, GroupID: &group.ID, Group: group}
			logs := &openAIRecordUsageLogRepoStub{inserted: true}
			bills := &openAIRecordUsageBillingRepoStub{}
			svc := newOpenAIRecordUsageServiceForTest(logs, &openAIRecordUsageUserRepoStub{}, &openAIRecordUsageSubRepoStub{}, nil)
			cache := newEmptyChannelCache()
			cache.pricingByGroupModel[channelModelKey{groupID: 51, model: "seedance-2.5"}] = &ChannelModelPricing{Models: []string{"seedance-2.5"}, BillingMode: BillingModeVideo, Intervals: []PricingInterval{{TierLabel: tc.resolution, PerRequestPrice: &tc.price}}}
			cache.channelByGroupID[51] = &Channel{ID: 14, Status: StatusActive}
			cache.groupPlatform[51] = ""
			cache.loadedAt = time.Now()
			cs := &ChannelService{}
			cs.cache.Store(cache)
			svc.resolver = NewModelPricingResolver(cs, svc.billingService)
			svc.usageBillingRepo = bills
			require.Equal(t, BillingModeVideo, svc.SeedanceMediaBillingMode(context.Background(), key, "seedance-2.5"))
			rid := "grok-video:seedance:video_seedance_c63f719e-c6df-48f3-b7af-6aa52c0b99f5"
			require.NoError(t, svc.RecordUsage(context.Background(), &OpenAIRecordUsageInput{Result: &OpenAIForwardResult{RequestID: rid, Model: "seedance-2.5", BillingModel: "seedance-2.5", VideoCount: 1, VideoDurationSeconds: tc.seconds, VideoResolution: tc.resolution}, APIKey: key, User: &User{ID: 1}, Account: &Account{ID: 267, Platform: PlatformOpenAI}}))
			require.InDelta(t, tc.want, logs.lastLog.ActualCost, 1e-9)
			require.InDelta(t, tc.want, bills.lastCmd.BalanceCost, 1e-9)
			require.Equal(t, "video", *logs.lastLog.BillingMode)
			require.Equal(t, 0, logs.lastLog.OutputTokens)
			require.Equal(t, rid, bills.lastCmd.RequestID)
			require.Equal(t, rid, logs.lastLog.RequestID)
		})
	}
}
