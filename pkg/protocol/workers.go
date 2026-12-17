package protocol

import (
	"runtime"

	"github.com/luxfi/threshold/pkg/pool"
	thresholdProtocol "github.com/luxfi/threshold/pkg/protocol"
)

// MaxProtocolWorkers caps per-session worker goroutines so containers running
// with a bounded GOMAXPROCS/CPU quota on high-core hosts (e.g. 112 vCPUs) do
// not spawn hundreds of workers per ceremony.
const MaxProtocolWorkers = 16

// WorkerCount returns the bounded worker count for threshold protocol handlers
// and pools: min(max(runtime.GOMAXPROCS(0), 1), MaxProtocolWorkers).
func WorkerCount() int {
	return clampWorkerCount(runtime.GOMAXPROCS(0))
}

func clampWorkerCount(n int) int {
	if n < 1 {
		return 1
	}
	if n > MaxProtocolWorkers {
		return MaxProtocolWorkers
	}
	return n
}

// DefaultThresholdConfig returns a threshold protocol.Config sized from
// WorkerCount() rather than runtime.NumCPU()*2.
func DefaultThresholdConfig() *thresholdProtocol.Config {
	cfg := thresholdProtocol.DefaultConfig()
	workers := WorkerCount()
	cfg.Workers = workers
	if cfg.PriorityWorkers > workers {
		cfg.PriorityWorkers = workers
	}
	return cfg
}

// NewThresholdPool creates a threshold worker pool sized from WorkerCount()
// instead of passing 0 (which defaults to runtime.NumCPU()).
func NewThresholdPool() *pool.Pool {
	return pool.NewPool(WorkerCount())
}
