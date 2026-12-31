package checks

import (
	"strings"
	"sync"

	"github.com/Adarsh-S-R/KeylineAD/internal/adcs"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// The template rules ask the same questions many times: who is Tier 0, which groups an account
// is in, and who can enroll in each template at which CA. Each answer walks every account, so on
// a large domain ESC9 alone (templates x templates enrollment lookups) took minutes. While RunAll
// runs, the answers are kept per ScanData and reused; the data does not change during a run.
// Outside RunAll (a rule called on its own, as tests do) nothing is cached, so data changed
// between calls is always read again.

// templateID names a template. A merged import may carry no DN, and then two domains' templates
// can share a name; the objectGUID tells them apart when it was collected.
type templateID struct {
	dn, guid, name string
}

func templateIDOf(t model.CertTemplate) templateID {
	return templateID{dn: strings.ToLower(t.DN), guid: t.ObjectGUID, name: t.Name}
}

type enrollKey struct {
	templateID
	needAuth bool
}

type enrollAnswer struct {
	principals, cas []string
}

type runCache struct {
	mu       sync.Mutex
	privOn   func(dn string) map[string]bool
	groupsOf func(string) map[string]bool
	enroll   map[enrollKey]enrollAnswer
	// templates counts the templates per identity: an answer is kept only for one that is unique.
	templates map[templateID]int
	// delegations is the shared pass over all permissions (delegation.go).
	delegations *delegations
	// gpoEffect is which GPOs apply together on some computer (gpo_effect.go).
	gpoEffect *gpoEffect
}

var runCaches struct {
	sync.Mutex
	active int
	byData map[*model.ScanData]*runCache
}

// beginRunCache turns caching on until the matching endRunCache.
func beginRunCache() {
	runCaches.Lock()
	defer runCaches.Unlock()
	if runCaches.active == 0 {
		runCaches.byData = map[*model.ScanData]*runCache{}
	}
	runCaches.active++
}

func endRunCache() {
	runCaches.Lock()
	defer runCaches.Unlock()
	runCaches.active--
	if runCaches.active == 0 {
		runCaches.byData = nil
	}
}

// cacheFor returns the cache for data, or nil when no run is active.
func cacheFor(data *model.ScanData) *runCache {
	runCaches.Lock()
	defer runCaches.Unlock()
	if runCaches.active == 0 {
		return nil
	}
	c := runCaches.byData[data]
	if c == nil {
		c = &runCache{enroll: map[enrollKey]enrollAnswer{}, templates: map[templateID]int{}}
		for _, t := range data.CertTemplates {
			c.templates[templateIDOf(t)]++
		}
		runCaches.byData[data] = c
	}
	return c
}

// cachedPrivilegedSIDsOn is privilegedSIDsOn for one object, built once per run. Callers must not
// change the map.
func cachedPrivilegedSIDsOn(data *model.ScanData, dn string) map[string]bool {
	c := cacheFor(data)
	if c == nil {
		return privilegedSIDsOn(data)(dn)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.privOn == nil {
		c.privOn = privilegedSIDsOn(data)
	}
	return c.privOn(dn)
}

// cachedGroupClosure is adcs.GroupClosure, built once per run. The closure keeps its own memo,
// so calls through it are serialised.
func cachedGroupClosure(data *model.ScanData) func(string) map[string]bool {
	c := cacheFor(data)
	if c == nil {
		return adcs.GroupClosure(data)
	}
	c.mu.Lock()
	if c.groupsOf == nil {
		c.groupsOf = adcs.GroupClosure(data)
	}
	g := c.groupsOf
	c.mu.Unlock()
	return func(sid string) map[string]bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return g(sid)
	}
}

// cachedEnrollment memoises compute per template and needAuth for the run. Templates that cannot be
// told apart are computed each time, so none gets the answer of another.
func cachedEnrollment(data *model.ScanData, t model.CertTemplate, needAuth bool, compute func() ([]string, []string)) ([]string, []string) {
	c := cacheFor(data)
	id := templateIDOf(t)
	if c == nil || c.templates[id] != 1 {
		return compute()
	}
	k := enrollKey{templateID: id, needAuth: needAuth}
	c.mu.Lock()
	a, ok := c.enroll[k]
	c.mu.Unlock()
	if !ok {
		p, cas := compute()
		a = enrollAnswer{principals: p, cas: cas}
		c.mu.Lock()
		c.enroll[k] = a
		c.mu.Unlock()
	}
	return append([]string(nil), a.principals...), append([]string(nil), a.cas...)
}
