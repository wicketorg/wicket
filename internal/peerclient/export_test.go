package peerclient

// SetOnSingleflightJoin registers a test hook called synchronously after
// singleflight.DoChan registers a caller in the flight group.
func (c *Client) SetOnSingleflightJoin(fn func()) {
	c.serverKeys.onDoChan = fn
}

// NegativeCacheLen returns the current number of negative entries in the cache.
func (c *Client) NegativeCacheLen() int {
	c.serverKeys.cacheMu.Lock()
	defer c.serverKeys.cacheMu.Unlock()
	count := 0
	for _, rec := range c.serverKeys.cache {
		if rec.kind == ServerKeyCacheNegative {
			count++
		}
	}
	return count
}

// PositiveCacheLen returns the current number of positive entries in the cache.
func (c *Client) PositiveCacheLen() int {
	c.serverKeys.cacheMu.Lock()
	defer c.serverKeys.cacheMu.Unlock()
	count := 0
	for _, rec := range c.serverKeys.cache {
		if rec.kind == ServerKeyCachePositive {
			count++
		}
	}
	return count
}

// MismatchCacheLen returns the current number of mismatch entries in the cache.
func (c *Client) MismatchCacheLen() int {
	c.serverKeys.cacheMu.Lock()
	defer c.serverKeys.cacheMu.Unlock()
	count := 0
	for _, rec := range c.serverKeys.cache {
		count += len(rec.mismatches)
	}
	return count
}
