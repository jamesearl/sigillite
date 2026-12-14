package gateway

import "time"

func (g *Gateway) SetCompare(f func(a, b []byte) int) { g.compare = f }

func (g *Gateway) SetAcceptWait(f func(time.Duration) <-chan time.Time) { g.acceptWait = f }
