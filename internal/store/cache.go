package store

import (
	"os"
	"strconv"
	"sync"
	"unsafe"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// scanCacheSize is how many decoded scans stay in memory. A 100,000-user scan takes about
// 1.5 GB decoded, so the default is small; KEYLINEAD_SCAN_CACHE overrides it (0 turns it off).
func scanCacheSize() int {
	if v, err := strconv.Atoi(os.Getenv("KEYLINEAD_SCAN_CACHE")); err == nil && v >= 0 {
		return v
	}
	return 2
}

type scanEntry struct {
	ready chan struct{}
	sr    *model.ScanResult
	g     *graph.Graph
	m     *ScanMeta
	err   error
	gen   uint64
}

// scanCache keeps the last few decoded scans, least recently used out first. A write to a
// scan bumps its generation, so a decode that started before the write is never cached.
type scanCache struct {
	mu      sync.Mutex
	entries map[string]*scanEntry
	order   []string // least recently used first
	gens    map[string]uint64
}

func (c *scanCache) get(id string, load func(string) (*model.ScanResult, *graph.Graph, *ScanMeta, error)) (*model.ScanResult, *graph.Graph, *ScanMeta, error) {
	size := scanCacheSize()
	if size == 0 {
		return load(id)
	}
	c.mu.Lock()
	if c.entries == nil {
		c.entries = map[string]*scanEntry{}
		c.gens = map[string]uint64{}
	}
	if e, ok := c.entries[id]; ok {
		c.touch(id)
		c.mu.Unlock()
		<-e.ready
		if e.err != nil {
			return nil, nil, nil, e.err
		}
		m := *e.m // ScanMeta is small; hand out a copy
		return e.sr, e.g, &m, nil
	}
	e := &scanEntry{ready: make(chan struct{}), gen: c.gens[id]}
	c.entries[id] = e
	c.touch(id)
	c.mu.Unlock()

	e.sr, e.g, e.m, e.err = load(id)
	close(e.ready)

	c.mu.Lock()
	if e.err != nil || c.gens[id] != e.gen {
		if c.entries[id] == e {
			c.remove(id)
		}
	} else {
		for len(c.order) > size {
			c.remove(c.order[0])
		}
	}
	c.mu.Unlock()
	if e.err != nil {
		return nil, nil, nil, e.err
	}
	m := *e.m
	return e.sr, e.g, &m, nil
}

func (c *scanCache) touch(id string) {
	for i, x := range c.order {
		if x == id {
			c.order = append(c.order[:i], c.order[i+1:]...)
			break
		}
	}
	c.order = append(c.order, id)
}

func (c *scanCache) remove(id string) {
	delete(c.entries, id)
	for i, x := range c.order {
		if x == id {
			c.order = append(c.order[:i], c.order[i+1:]...)
			break
		}
	}
}

// drop forgets a scan after it changed.
func (c *scanCache) drop(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gens == nil {
		c.gens = map[string]uint64{}
	}
	c.gens[id]++
	if c.entries != nil {
		c.remove(id)
	}
}

func (c *scanCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gens == nil {
		c.gens = map[string]uint64{}
	}
	for id := range c.entries {
		c.gens[id]++
	}
	c.entries = map[string]*scanEntry{}
	c.order = nil
}

// bytesAsString hands a freshly encoded JSON buffer to SQLite as TEXT without copying it. The
// caller must not change b afterwards.
func bytesAsString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return unsafe.String(&b[0], len(b))
}
