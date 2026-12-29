package agent

import (
	"testing"
	"time"
)

func TestEffectiveProcStateInterval(t *testing.T) {
	cases := []struct {
		name string
		opt  Options
		want time.Duration
	}{
		{"默认跟随主循环", Options{Interval: 5 * time.Minute}, 5 * time.Minute},
		{"proc-state 独立降频", Options{Interval: 5 * time.Minute, ProcStateInterval: 30 * time.Second}, 30 * time.Second},
		{"maps 更短取 maps", Options{Interval: 5 * time.Minute, ProcStateInterval: 2 * time.Minute, MapsInterval: 20 * time.Second}, 20 * time.Second},
		{"fd 更短取 fd", Options{Interval: 5 * time.Minute, MapsInterval: 20 * time.Second, FDInterval: 10 * time.Second}, 10 * time.Second},
		{"maps/fd 更长仍按 proc-state", Options{Interval: 5 * time.Minute, ProcStateInterval: 30 * time.Second, MapsInterval: 10 * time.Minute, FDInterval: 20 * time.Minute}, 30 * time.Second},
	}
	for _, tc := range cases {
		if got := effectiveProcStateInterval(tc.opt); got != tc.want {
			t.Errorf("%s: got %s want %s", tc.name, got, tc.want)
		}
	}
}
