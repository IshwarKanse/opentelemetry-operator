// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package v1alpha1_test

import (
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
)

func TestAdvisorSampling_EffectivePercent(t *testing.T) {
	for _, tc := range []struct {
		name    string
		percent int32
		want    int32
	}{
		{name: "zero uses the default", percent: 0, want: v1alpha1.DefaultAdvisorSamplingPercent},
		{name: "negative uses the default", percent: -5, want: v1alpha1.DefaultAdvisorSamplingPercent},
		{name: "set value is kept", percent: 25, want: 25},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sampling := v1alpha1.AdvisorSampling{Percent: tc.percent}
			if got := sampling.EffectivePercent(); got != tc.want {
				t.Errorf("EffectivePercent() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestAdvisorSampling_EffectiveWindow(t *testing.T) {
	for _, tc := range []struct {
		name   string
		window time.Duration
		want   time.Duration
	}{
		{name: "zero uses the default", window: 0, want: v1alpha1.DefaultAdvisorSamplingWindow},
		{name: "negative uses the default", window: -time.Hour, want: v1alpha1.DefaultAdvisorSamplingWindow},
		{name: "set value is kept", window: 90 * time.Minute, want: 90 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sampling := v1alpha1.AdvisorSampling{Window: metav1.Duration{Duration: tc.window}}
			if got := sampling.EffectiveWindow(); got != tc.want {
				t.Errorf("EffectiveWindow() = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestAdvisorSampling_Defaults(t *testing.T) {
	if v1alpha1.DefaultAdvisorSamplingPercent != 1 {
		t.Errorf("DefaultAdvisorSamplingPercent = %d, want 1", v1alpha1.DefaultAdvisorSamplingPercent)
	}
	if v1alpha1.DefaultAdvisorSamplingWindow != 6*time.Hour {
		t.Errorf("DefaultAdvisorSamplingWindow = %s, want 6h", v1alpha1.DefaultAdvisorSamplingWindow)
	}
}
