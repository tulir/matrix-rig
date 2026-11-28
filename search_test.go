// SPDX-License-Identifier: MPL-2.0
package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

type searchFunc func(uint64, uint32) (uint64, bool, error)

func (f searchFunc) Search(start uint64, count uint32) (uint64, bool, error) { return f(start, count) }

func TestSearchExhaustion(t *testing.T) {
	next, dispatched := nonceLimit-5, uint64(0)
	searcher := searchFunc(func(start uint64, count uint32) (uint64, bool, error) {
		if start != next || count == 0 || count > 3 || start+uint64(count) > nonceLimit {
			t.Fatalf("invalid batch %x + %d", start, count)
		}
		next += uint64(count)
		dispatched += uint64(count)
		return 0, false, nil
	})
	_, checked, err := searchNonces(context.Background(), searcher, nonceLimit-5, 3, -1, 1, nil)
	if !errors.Is(err, errNonceExhausted) || checked != 5 || dispatched != 5 || next != nonceLimit {
		t.Fatalf("checked=%d dispatched=%d next=%x err=%v", checked, dispatched, next, err)
	}
}

func TestSearchStops(t *testing.T) {
	never := searchFunc(func(uint64, uint32) (uint64, bool, error) { t.Fatal("unexpected dispatch"); return 0, false, nil })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, checked, err := searchNonces(ctx, never, 0, 4096, -1, 1, nil); checked != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("checked=%d err=%v", checked, err)
	}
	if _, checked, err := searchNonces(context.Background(), never, 0, 4096, 0, 1, nil); checked != 0 || !errors.Is(err, errTimeLimit) {
		t.Fatalf("checked=%d err=%v", checked, err)
	}
	sentinel := errors.New("device error")
	broken := searchFunc(func(uint64, uint32) (uint64, bool, error) { return 0, false, sentinel })
	if _, _, err := searchNonces(context.Background(), broken, 0, 4096, -1, 1, nil); !errors.Is(err, sentinel) {
		t.Fatal(err)
	}
	invalid := searchFunc(func(start uint64, count uint32) (uint64, bool, error) { return start + uint64(count), true, nil })
	if _, _, err := searchNonces(context.Background(), invalid, 0, 4096, -1, 1, nil); err == nil {
		t.Fatal("accepted nonce outside batch")
	}
}

func TestSearchFindsBeforeFirstReport(t *testing.T) {
	calls, reports := 0, 0
	searcher := searchFunc(func(start uint64, count uint32) (uint64, bool, error) {
		calls++
		if calls == 3 {
			return start + uint64(count) - 1, true, nil
		}
		return 0, false, nil
	})
	nonce, checked, err := searchNonces(context.Background(), searcher, 99, 7, -1, 7, func(checked, next uint64, elapsed time.Duration) {
		reports++
		if next != 99+checked || elapsed <= 0 {
			t.Fatalf("invalid progress: %d/%d/%s", checked, next, elapsed)
		}
	})
	if err != nil || checked != 21 || nonce != 119 || calls != 3 || reports != 0 {
		t.Fatalf("nonce=%d checked=%d calls=%d reports=%d err=%v", nonce, checked, calls, reports, err)
	}
}

func TestSearchProgressThrottling(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls, reports := uint64(0), 0
	searcher := searchFunc(func(start uint64, count uint32) (uint64, bool, error) {
		calls++
		time.Sleep(100 * time.Millisecond)
		return 0, false, nil
	})
	_, checked, err := searchNonces(ctx, searcher, 99, 7, 5*time.Second, 1, func(checked, next uint64, elapsed time.Duration) {
		reports++
		if elapsed < time.Second || next != 99+checked {
			t.Errorf("reported too early or with invalid progress: %d/%d/%s", checked, next, elapsed)
		}
		cancel()
	})
	if !errors.Is(err, context.Canceled) || reports != 1 || checked != calls*7 {
		t.Fatalf("checked=%d calls=%d reports=%d err=%v", checked, calls, reports, err)
	}
}
