package protocol

import (
	"runtime"
	"testing"
)

func TestClampWorkerCount(t *testing.T) {
	cases := []struct {
		in   int
		want int
	}{
		{-4, 1},
		{0, 1},
		{1, 1},
		{4, 4},
		{16, 16},
		{32, MaxProtocolWorkers},
		{112, MaxProtocolWorkers},
	}
	for _, tc := range cases {
		if got := clampWorkerCount(tc.in); got != tc.want {
			t.Errorf("clampWorkerCount(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestDefaultThresholdConfigRespectsGOMAXPROCS(t *testing.T) {
	prev := runtime.GOMAXPROCS(2)
	defer runtime.GOMAXPROCS(prev)

	if got := WorkerCount(); got != 2 {
		t.Fatalf("WorkerCount() = %d, want 2", got)
	}

	cfg := DefaultThresholdConfig()
	if cfg.Workers != 2 {
		t.Fatalf("DefaultThresholdConfig().Workers = %d, want 2", cfg.Workers)
	}
	if cfg.PriorityWorkers != 2 {
		t.Fatalf("DefaultThresholdConfig().PriorityWorkers = %d, want 2", cfg.PriorityWorkers)
	}

	runtime.GOMAXPROCS(64)
	if got := WorkerCount(); got != MaxProtocolWorkers {
		t.Fatalf("WorkerCount() with GOMAXPROCS=64 = %d, want %d", got, MaxProtocolWorkers)
	}
	cfg = DefaultThresholdConfig()
	if cfg.Workers != MaxProtocolWorkers {
		t.Fatalf("DefaultThresholdConfig().Workers with GOMAXPROCS=64 = %d, want %d", cfg.Workers, MaxProtocolWorkers)
	}
}
