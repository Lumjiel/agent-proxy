package main

import (
	"container/list"
	"strings"
	"sync"
	"time"
)

// shaCache memoizes blob shas so consecutive writes to the same file skip the
// GET /contents round trip. A cached sha of "" means "file does not exist"
// (create path) — also a valid cache hit. External changes are handled by:
// TTL, 409/422 responses invalidating the entry, and webhook push events
// clearing the whole repo prefix.
type shaEntry struct {
	key string
	sha string
	exp time.Time
}

type shaCache struct {
	mu    sync.Mutex
	cap   int
	ttl   time.Duration
	m     map[string]*list.Element
	order *list.List
}

func newSHACache(capacity int, ttl time.Duration) *shaCache {
	return &shaCache{cap: capacity, ttl: ttl, m: make(map[string]*list.Element), order: list.New()}
}

func shaKey(platform, owner, repo, branch, path string) string {
	return strings.Join([]string{platform, owner, repo, branch, path}, "|")
}

func repoKeyPrefix(platform, owner, repo string) string {
	return strings.Join([]string{platform, owner, repo, ""}, "|")
}

func (c *shaCache) get(key string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.m[key]
	if !ok {
		return "", false
	}
	e := el.Value.(*shaEntry)
	if time.Now().After(e.exp) {
		c.order.Remove(el)
		delete(c.m, key)
		return "", false
	}
	c.order.MoveToFront(el)
	return e.sha, true
}

func (c *shaCache) put(key, sha string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, exists := c.m[key]; exists {
		c.order.MoveToFront(el)
		el.Value.(*shaEntry).sha = sha
		el.Value.(*shaEntry).exp = time.Now().Add(c.ttl)
		return
	}
	if c.order.Len() >= c.cap {
		if back := c.order.Back(); back != nil {
			c.order.Remove(back)
			delete(c.m, back.Value.(*shaEntry).key)
		}
	}
	el := c.order.PushFront(&shaEntry{key: key, sha: sha, exp: time.Now().Add(c.ttl)})
	c.m[key] = el
}

func (c *shaCache) invalidate(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.m[key]; ok {
		c.order.Remove(el)
		delete(c.m, key)
	}
}

func (c *shaCache) invalidatePrefix(prefix string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, el := range c.m {
		if strings.HasPrefix(k, prefix) {
			c.order.Remove(el)
			delete(c.m, k)
		}
	}
}

// ---------- local rate limiting (issue #16, zero-dependency token bucket) ----------
