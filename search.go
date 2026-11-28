// SPDX-License-Identifier: MPL-2.0
package main

import (
	"context"
	"errors"
	"fmt"
	"time"
)

var errTimeLimit = errors.New("no solution found within the time limit")
var errNonceExhausted = errors.New("nonce range exhausted; restart with a new timestamp")

type nonceSearcher interface {
	Search(start uint64, count uint32) (nonce uint64, found bool, err error)
}

func searchNonces(ctx context.Context, searcher nonceSearcher, start uint64, batchLimit uint32, maxDuration time.Duration, logInterval uint64, report func(uint64, uint64, time.Duration)) (uint64, uint64, error) {
	if start >= nonceLimit || batchLimit == 0 || logInterval == 0 {
		return 0, 0, fmt.Errorf("invalid search range, batch size or log interval")
	}
	started := time.Now()
	batchSize := min(uint32(4096), batchLimit)
	var checked, lastReport uint64
	lastReportTime := started
	for start < nonceLimit {
		if err := ctx.Err(); err != nil {
			return 0, checked, err
		}
		if maxDuration >= 0 && time.Since(started) >= maxDuration {
			return 0, checked, errTimeLimit
		}
		count := uint32(min(uint64(batchSize), nonceLimit-start))
		batchStart := time.Now()
		nonce, found, err := searcher.Search(start, count)
		if err != nil {
			return 0, checked, err
		}
		batchDuration := time.Since(batchStart)
		checked += uint64(count)
		if found {
			if nonce < start || nonce >= start+uint64(count) {
				return 0, checked, fmt.Errorf("device returned a nonce outside the dispatched batch")
			}
			return nonce, checked, nil
		}
		start += uint64(count)
		now := time.Now()
		if checked-lastReport >= logInterval && now.Sub(lastReportTime) >= time.Second && report != nil {
			report(checked, start, now.Sub(started))
			lastReport = checked
			lastReportTime = now
		}
		if batchDuration > 0 {
			scale := min(4.0, max(0.25, float64(200*time.Millisecond)/float64(batchDuration)))
			batchSize = uint32(min(float64(batchLimit), max(1.0, float64(count)*scale)))
		}
	}
	return 0, checked, errNonceExhausted
}
