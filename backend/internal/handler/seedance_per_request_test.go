//go:build unit

package handler

import (
	"context"
	middleware "github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestSeedancePerRequestCompletion(t *testing.T) {
	for _, tc := range []struct {
		name                            string
		marker, completed, priced, want bool
		tokens                          int
	}{
		{"success_without_tokens", true, true, true, true, 0},
		{"success_with_real_tokens", true, true, true, true, 123},
		{"pending_or_failed", true, false, true, false, 0},
		{"historical_task", false, true, true, false, 0},
		{"historical_with_late_usage", false, true, true, false, 123},
		{"price_removed", true, true, false, false, 0},
		{"token_mode_missing_usage", false, true, false, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _, bindings, _ := newGrokMediaSlotHandler(t, false, false, service.PlatformOpenAI)
			c, _ := grokMediaSlotContext(context.Background(), false)
			key, _ := middleware.GetAPIKeyFromContext(c)
			subject, _ := middleware.GetAuthSubjectFromContext(c)
			price := 1.0
			if tc.priced {
				key.Group.ModelPricing = []service.ChannelModelPricing{{Models: []string{"seedance-2.5"}, BillingMode: service.BillingModePerRequest, PerRequestPrice: &price}}
			}
			id := "seedance:new-task"
			require.NoError(t, h.gatewayService.StoreGrokVideoPendingBilling(context.Background(), id, subject.UserID, key.ID, service.GrokVideoPendingBilling{Model: "seedance-2.5", SeedancePerRequest: tc.marker, VideoResolution: "480p", VideoDurationSeconds: 4}))
			result := &service.OpenAIForwardResult{SeedanceCompleted: tc.completed, ResponseID: id, Usage: service.OpenAIUsage{OutputTokens: tc.tokens}}
			got := prepareSeedanceCompletionBilling(context.Background(), h, key, subject, id, result)
			if !tc.want {
				require.Nil(t, got)
				require.Empty(t, bindings.billed)
				return
			}
			require.NotNil(t, got)
			require.Equal(t, 1, got.VideoCount)
			require.Equal(t, tc.tokens, got.Usage.OutputTokens)
			require.Equal(t, "480p", got.VideoResolution)
			require.Equal(t, 4, got.VideoDurationSeconds)
			for i := 0; i < 10; i++ {
				require.Nil(t, prepareSeedanceCompletionBilling(context.Background(), h, key, subject, id, result))
			}
			require.Len(t, bindings.billed, 1)
			require.NoError(t, h.gatewayService.ReleaseGrokVideoBilling(context.Background(), id, subject.UserID, key.ID))
			require.NotNil(t, prepareSeedanceCompletionBilling(context.Background(), h, key, subject, id, result))
		})
	}
}

func (s *grokMediaSlotBindings) ReleaseGrokVideoBilled(_ context.Context, key string) error {
	delete(s.billed, key)
	return nil
}

func TestSeedancePerSecondCompletion(t *testing.T) {
	for _, tc := range []struct {
		name       string
		marker     service.BillingMode
		completed  bool
		seconds    int
		resolution string
		want       bool
	}{
		{"success", service.BillingModeVideo, true, 6, "720p", true},
		{"failed", service.BillingModeVideo, false, 6, "720p", false},
		{"old_per_request", service.BillingModePerRequest, true, 6, "720p", false},
		{"historical", "", true, 6, "720p", false},
		{"no_duration", service.BillingModeVideo, true, 0, "720p", false},
		{"no_resolution", service.BillingModeVideo, true, 6, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _, bindings, _ := newGrokMediaSlotHandler(t, false, false, service.PlatformOpenAI)
			c, _ := grokMediaSlotContext(context.Background(), false)
			key, _ := middleware.GetAPIKeyFromContext(c)
			subject, _ := middleware.GetAuthSubjectFromContext(c)
			price := 0.75
			key.Group.ModelPricing = []service.ChannelModelPricing{{Models: []string{"seedance-2.5"}, BillingMode: service.BillingModeVideo, PerRequestPrice: &price}}
			id := "seedance:video_seedance_c63f719e-c6df-48f3-b7af-6aa52c0b99f5"
			require.NoError(t, h.gatewayService.StoreGrokVideoPendingBilling(context.Background(), id, subject.UserID, key.ID, service.GrokVideoPendingBilling{Model: "seedance-2.5", SeedanceBillingMode: tc.marker, VideoDurationSeconds: tc.seconds, VideoResolution: tc.resolution}))
			result := &service.OpenAIForwardResult{ResponseID: id, SeedanceCompleted: tc.completed}
			got := prepareSeedanceCompletionBilling(context.Background(), h, key, subject, id, result)
			if !tc.want {
				require.Nil(t, got)
				require.Empty(t, bindings.billed)
				return
			}
			require.NotNil(t, got)
			require.Equal(t, 1, got.VideoCount)
			require.Equal(t, 6, got.VideoDurationSeconds)
			require.Equal(t, "720p", got.VideoResolution)
			require.Equal(t, 0, got.Usage.OutputTokens)
			require.Nil(t, prepareSeedanceCompletionBilling(context.Background(), h, key, subject, id, result))
		})
	}
}
