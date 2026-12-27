package peerclient

// SetOnSingleflightJoin registers a test hook called synchronously after
// singleflight.DoChan registers a caller in the flight group.
func (c *Client) SetOnSingleflightJoin(fn func()) {
	c.serverKeys.onDoChan = fn
}

// NegativeCacheLen returns the current number of entries in the negative cache.
func (c *Client) NegativeCacheLen() int {
	c.serverKeys.negMu.Lock()
	defer c.serverKeys.negMu.Unlock()
	return len(c.serverKeys.negCache)
}

// PositiveCacheLen returns the current number of entries in the positive cache.
func (c *Client) PositiveCacheLen() int {
	c.serverKeys.negMu.Lock()
	defer c.serverKeys.negMu.Unlock()
	return len(c.serverKeys.posCache)
}

// MismatchCacheLen returns the current number of entries in the mismatch cache.
func (c *Client) MismatchCacheLen() int {
	c.serverKeys.negMu.Lock()
	defer c.serverKeys.negMu.Unlock()
	return len(c.serverKeys.mismatchCache)
}
